/* SPDX-License-Identifier: GPL-2.0 */

struct whisky_nt_pnp_eject_target {
    struct list_head link;
    struct whisky_nt_pnp_device_node *node;
    struct whisky_nt_object *pdo;
    struct whisky_nt_device_object_layout *top;
    void *irp;
    u32 previous_state;
    bool blocked;
    bool notified;
    bool queried;
};

static u32 whisky_nt_pnp_add_eject_target_locked(
    struct list_head *targets, struct whisky_nt_pnp_device_node *node)
{
    struct whisky_nt_pnp_eject_target *target;

    lockdep_assert_held(&whisky_nt_pnp_lock);
    if (node->removed || !node->present || node->removal_pending ||
        !node->is_pdo || !node->device_object)
        return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
    list_for_each_entry(target, targets, link)
        if (target->node == node)
            return WHISKY_NT_STATUS_SUCCESS;
    target = kzalloc(sizeof(*target), GFP_KERNEL);
    if (!target)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    target->pdo = whisky_object_get(node->device_object);
    target->node = whisky_nt_pnp_node_get(node);
    list_add_tail(&target->link, targets);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_pnp_collect_eject_relations(
    struct list_head *targets, struct whisky_nt_pnp_eject_target *target,
    u32 relation_type)
{
    struct whisky_nt_device_relations_layout *relations;
    struct whisky_nt_pool_allocation *allocation;
    unsigned long flags;
    u32 capacity, count, status;
    u8 *stack;

    whisky_nt_IoReuseIrp(target->irp, WHISKY_NT_STATUS_NOT_SUPPORTED);
    stack = whisky_nt_irp_next_stack(target->irp);
    stack[0] = 0x1b; /* IRP_MJ_PNP */
    stack[1] = 7; /* IRP_MN_QUERY_DEVICE_RELATIONS */
    WRITE_ONCE(*(u32 *)(stack + 8), relation_type);
    status = whisky_nt_IoSynchronousCallDriver(target->top, target->irp);
    relations = READ_ONCE(*(void **)((u8 *)target->irp + 0x38));
    if (!relations)
        return status == WHISKY_NT_STATUS_NOT_SUPPORTED ? WHISKY_NT_STATUS_SUCCESS : status;

    spin_lock_irqsave(&whisky_nt_pool_lock, flags);
    allocation = xa_load(&whisky_nt_pool_allocations, (unsigned long)relations >> 4);
    if (!allocation || allocation->user_pointer != relations ||
        allocation->requested_size < sizeof(*relations)) {
        spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    capacity = (allocation->requested_size - sizeof(*relations)) / sizeof(void *);
    spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
    count = READ_ONCE(relations->count);
    if (count > capacity) {
        count = capacity;
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
    }
    if (status == WHISKY_NT_STATUS_NOT_SUPPORTED)
        status = WHISKY_NT_STATUS_SUCCESS;
    for (u32 index = 0; index < count; ++index) {
        struct whisky_nt_object *object = whisky_adopt_native_body_reference(
            READ_ONCE(relations->objects[index]), WHISKY_NT_OBJECT_DEVICE);
        struct whisky_nt_pnp_device_node *node =
            object ? whisky_nt_pnp_node_from_device(object->native_body) : NULL;

        if ((s32)status >= 0) {
            mutex_lock(&whisky_nt_pnp_lock);
            status = node ? whisky_nt_pnp_add_eject_target_locked(targets, node) :
                            WHISKY_NT_STATUS_NO_SUCH_DEVICE;
            mutex_unlock(&whisky_nt_pnp_lock);
        }
        whisky_nt_pnp_node_put(node);
        whisky_object_put(object);
    }
    whisky_nt_pool_free(relations, 0, false, 0);
    return status;
}

static u32 whisky_nt_pnp_collect_eject_targets(struct list_head *targets)
{
    struct whisky_nt_pnp_eject_target *target;
    struct whisky_nt_pnp_device_node *child;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    list_for_each_entry(target, targets, link) {
        mutex_lock(&whisky_nt_pnp_lock);
        list_for_each_entry(child, &whisky_nt_pnp_nodes, node) {
            if (child->parent_node != target->node || !child->present)
                continue;
            status = whisky_nt_pnp_add_eject_target_locked(targets, child);
            if (status)
                break;
        }
        mutex_unlock(&whisky_nt_pnp_lock);
        if (status)
            return status;
        target->top = whisky_nt_IoGetAttachedDeviceReference(target->pdo->native_body);
        if (!target->top)
            return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
        target->irp = whisky_nt_IoAllocateIrp(target->top->stack_size, 0);
        if (!target->irp)
            return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        status = whisky_nt_pnp_collect_eject_relations(targets, target, 1); /* EjectionRelations */
        if (!status)
            status = whisky_nt_pnp_collect_eject_relations(targets, target, 3); /* RemovalRelations */
        if (status)
            return status;
    }
    return status;
}

static u32 whisky_nt_pnp_order_eject_targets(struct list_head *targets)
{
    LIST_HEAD(ordered);
    struct whisky_nt_pnp_eject_target *target, *other;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    mutex_lock(&whisky_nt_pnp_lock);
    while (!list_empty(targets)) {
        list_for_each_entry_reverse(target, targets, link) {
            list_for_each_entry(other, targets, link)
                if (other->node->parent_node == target->node)
                    break;
            if (&other->link == targets)
                break;
        }
        if (&target->link == targets) {
            status = WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        list_move_tail(&target->link, &ordered);
    }
    list_splice_tail(&ordered, targets);
    mutex_unlock(&whisky_nt_pnp_lock);
    return status;
}

static u32 whisky_nt_pnp_eject_notify(struct whisky_nt_pnp_eject_target *target,
                                      u8 event_id, bool vetoable)
{
    struct whisky_nt_target_device_custom_notification event = {
        .version = 1,
        .size = offsetof(struct whisky_nt_target_device_custom_notification, name_buffer_offset),
        .event_guid = {
            event_id, 0x40, 0x3a, 0xcb, 0xf0, 0x46, 0xd0, 0x11,
            0xb0, 0x8f, 0, 0x60, 0x97, 0x13, 0x05, 0x3f,
        },
    };

    return whisky_nt_pnp_deliver_target_notification(
        target->pdo, target->node, &event, vetoable, !vetoable);
}

static u32 whisky_nt_pnp_eject_send(void *irp,
    struct whisky_nt_device_object_layout *device, u8 minor)
{
    u8 *stack;

    whisky_nt_IoReuseIrp(irp, WHISKY_NT_STATUS_NOT_SUPPORTED);
    stack = whisky_nt_irp_next_stack(irp);
    stack[0] = 0x1b;
    stack[1] = minor;
    return whisky_nt_IoSynchronousCallDriver(device, irp);
}

static u32 whisky_nt_pnp_query_eject_targets(struct list_head *targets)
{
    struct whisky_nt_pnp_eject_target *target;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    list_for_each_entry(target, targets, link) {
        target->pdo->device_eject_pending = true;
        target->blocked = true;
    }
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    list_for_each_entry(target, targets, link) {
        struct whisky_nt_object *cursor;
        bool busy = false;
        u32 status;

        target->notified = true;
        status = whisky_nt_pnp_eject_notify(target, 6, true); /* Query remove */
        if ((s32)status < 0)
            return status;
        target->queried = true;
        status = whisky_nt_pnp_eject_send(target->irp, target->top, 1); /* QUERY_REMOVE_DEVICE */
        if ((s32)status < 0 && status != WHISKY_NT_STATUS_NOT_SUPPORTED)
            return status;
        spin_lock_irqsave(&whisky_nt_device_lock, flags);
        for (cursor = target->pdo; cursor; cursor = cursor->device_upper)
            busy |= READ_ONCE(((struct whisky_nt_device_object_layout *)
                               cursor->native_body)->reference_count) != 0;
        spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
        if (busy)
            return 0x80000011U; /* STATUS_DEVICE_BUSY */
        mutex_lock(&whisky_nt_pnp_lock);
        if (target->node->removed) {
            mutex_unlock(&whisky_nt_pnp_lock);
            return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
        }
        target->previous_state = target->node->native.state;
        whisky_nt_pnp_native_set_state(target->node, 0x310); /* DeviceNodeQueryRemoved */
        mutex_unlock(&whisky_nt_pnp_lock);
    }
    return WHISKY_NT_STATUS_SUCCESS;
}

static void whisky_nt_pnp_process_eject(struct whisky_nt_pnp_state_action *action)
{
    LIST_HEAD(targets);
    struct whisky_nt_pnp_eject_target *target, *next;
    struct whisky_nt_device_object_layout *pdo = action->pdo->native_body;
    struct whisky_nt_object *parent = NULL;
    void *eject_irp = NULL;
    unsigned long flags;
    u32 status;
    bool committed = false;

    mutex_lock(&whisky_nt_pnp_lock);
    status = whisky_nt_pnp_add_eject_target_locked(&targets, action->device_node);
    if (!status && action->device_node->parent_node)
        parent = whisky_object_get(action->device_node->parent_node->device_object);
    mutex_unlock(&whisky_nt_pnp_lock);
    if (status)
        goto out;
    status = whisky_nt_pnp_collect_eject_targets(&targets);
    if (status)
        goto out;
    status = whisky_nt_pnp_order_eject_targets(&targets);
    if (status)
        goto out;
    eject_irp = whisky_nt_IoAllocateIrp(READ_ONCE(pdo->stack_size), 0);
    status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    if (!eject_irp)
        goto out;
    status = whisky_nt_pnp_query_eject_targets(&targets);
    if (status)
        goto out;

    committed = true;
    list_for_each_entry(target, &targets, link) {
        u32 removal_status = whisky_nt_pnp_eject_send(
            target->irp, target->top, 2); /* REMOVE_DEVICE */

        mutex_lock(&whisky_nt_pnp_lock);
        target->node->started = false;
        target->node->removal_status = removal_status;
        if (!target->node->removed)
            whisky_nt_pnp_native_set_state(target->node, 0x312); /* DeviceNodeRemoved */
        mutex_unlock(&whisky_nt_pnp_lock);
        whisky_nt_pnp_eject_notify(target, 8, false); /* Remove complete */
    }
    /* Ejection is performed only by the requested PDO's parent bus. */
    status = whisky_nt_pnp_eject_send(eject_irp, pdo, 0x11); /* EJECT */
    list_for_each_entry(target, &targets, link)
        whisky_nt_pnp_detach_device_node(target->pdo->native_body);
    if (parent)
        whisky_nt_IoInvalidateDeviceRelations(parent->native_body, 0); /* BusRelations */

out:
    if (!committed) {
        list_for_each_entry_reverse(target, &targets, link) {
            if (target->queried)
                whisky_nt_pnp_eject_send(target->irp, target->top, 3); /* CANCEL_REMOVE_DEVICE */
            if (target->notified)
                whisky_nt_pnp_eject_notify(target, 7, false); /* Remove cancelled */
            mutex_lock(&whisky_nt_pnp_lock);
            if (target->previous_state && !target->node->removed)
                whisky_nt_pnp_native_set_state(target->node, target->previous_state);
            mutex_unlock(&whisky_nt_pnp_lock);
        }
    }
    pr_info("whisky_ntmm: PnP orderly eject pdo=%px committed=%u status=%08x\n",
            pdo, committed, status);
    list_for_each_entry_safe(target, next, &targets, link) {
        if (target->blocked) {
            spin_lock_irqsave(&whisky_nt_device_lock, flags);
            target->pdo->device_eject_pending = false;
            spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
        }
        if (target->irp)
            whisky_nt_IoFreeIrp(target->irp);
        if (target->top)
            whisky_nt_ObfDereferenceObject(target->top);
        whisky_object_put(target->pdo);
        whisky_nt_pnp_node_put(target->node);
        list_del(&target->link);
        kfree(target);
    }
    if (eject_irp)
        whisky_nt_IoFreeIrp(eject_irp);
    whisky_object_put(parent);
}
