/* SPDX-License-Identifier: GPL-2.0 */

#define WHISKY_NT_DO_SHUTDOWN_REGISTERED 0x800U
#define WHISKY_NT_SHUTDOWN_POOL_TAG 0x68536f49U

/* 19041.2965 RVA 0x7b9fd0/0x7ba050. Each call, including duplicates,
 * puts a separately referenced 0x18-byte record at the head of its queue. */
struct whisky_nt_shutdown_entry {
    struct list_head link;
    struct whisky_nt_object *device;
};
static_assert(sizeof(struct whisky_nt_shutdown_entry) == 0x18);
static_assert(offsetof(struct whisky_nt_shutdown_entry, device) == 0x10);

static struct list_head whisky_nt_shutdown_queues[2] = {
    LIST_HEAD_INIT(whisky_nt_shutdown_queues[WHISKY_NTMM_SHUTDOWN_ORDINARY]),
    LIST_HEAD_INIT(whisky_nt_shutdown_queues[WHISKY_NTMM_SHUTDOWN_LAST_CHANCE]),
};
static unsigned int whisky_nt_shutdown_next_phase;
static DEFINE_MUTEX(whisky_nt_shutdown_lock);

static u32 whisky_nt_register_shutdown(void *device_body, unsigned int phase)
{
    struct whisky_nt_device_object_layout *device = device_body;
    struct whisky_nt_shutdown_entry *entry;
    struct whisky_nt_object *object;
    unsigned long flags;
    u32 status;

    whisky_nt_xstate_suspend();
    entry = whisky_nt_pool_allocate(0x200, sizeof(*entry),
                                    WHISKY_NT_SHUTDOWN_POOL_TAG);
    if (!entry) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    object = whisky_reference_native_body(device, WHISKY_NT_OBJECT_DEVICE);
    if (!object) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto free_entry;
    }

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    if (object->native_delete_pending || object->native_owner->native_unloading ||
        object->native_owner->native_delete_pending ||
        phase < whisky_nt_shutdown_next_phase) {
        spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
        whisky_object_put(object);
        status = WHISKY_NT_STATUS_DELETE_PENDING;
        goto free_entry;
    }
    entry->device = object;
    list_add(&entry->link, &whisky_nt_shutdown_queues[phase]);
    device->flags |= WHISKY_NT_DO_SHUTDOWN_REGISTERED;
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
    status = WHISKY_NT_STATUS_SUCCESS;
    goto out;

free_entry:
    whisky_nt_pool_free(entry, WHISKY_NT_SHUTDOWN_POOL_TAG, true, 0);
out:
    whisky_nt_xstate_resume();
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoRegisterShutdownNotification(void *device)
{
    return whisky_nt_register_shutdown(device, WHISKY_NTMM_SHUTDOWN_ORDINARY);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoRegisterLastChanceShutdownNotification(void *device)
{
    return whisky_nt_register_shutdown(device, WHISKY_NTMM_SHUTDOWN_LAST_CHANCE);
}

static void whisky_nt_shutdown_put_entry(struct whisky_nt_shutdown_entry *entry)
{
    whisky_object_put(entry->device);
    whisky_nt_pool_free(entry, WHISKY_NT_SHUTDOWN_POOL_TAG, true, 0);
}

/* RVA 0x9ae110 removes every match in both queues. A popped entry belongs
 * to the shutdown worker and retains the device through IRP completion. */
static void whisky_nt_shutdown_remove_device(struct whisky_nt_object *object)
{
    struct whisky_nt_device_object_layout *device = object->native_body;
    struct whisky_nt_shutdown_entry *entry, *next;
    unsigned long flags;
    LIST_HEAD(retired);

    spin_lock_irqsave(&whisky_nt_device_lock, flags);
    for (unsigned int phase = 0; phase < ARRAY_SIZE(whisky_nt_shutdown_queues);
         ++phase) {
        list_for_each_entry_safe(entry, next, &whisky_nt_shutdown_queues[phase], link)
            if (entry->device == object)
                list_move(&entry->link, &retired);
    }
    device->flags &= ~WHISKY_NT_DO_SHUTDOWN_REGISTERED;
    spin_unlock_irqrestore(&whisky_nt_device_lock, flags);

    list_for_each_entry_safe(entry, next, &retired, link) {
        list_del(&entry->link);
        whisky_nt_shutdown_put_entry(entry);
    }
}

static void WHISKY_NT_MS_ABI whisky_nt_IoUnregisterShutdownNotification(void *device)
{
    struct whisky_nt_object *object;

    whisky_nt_xstate_suspend();
    object = whisky_reference_native_body(device, WHISKY_NT_OBJECT_DEVICE);
    if (object) {
        whisky_nt_shutdown_remove_device(object);
        whisky_object_put(object);
    }
    whisky_nt_xstate_resume();
}

static void whisky_nt_shutdown_notify(struct whisky_nt_object *object)
{
    struct whisky_nt_dispatch_event event;
    u64 iosb[2] = {};
    void *top, *irp;
    bool admitted;
    u32 status;

    /* Target IoShutdownSystem takes the current attached top rather than
     * retaining the stack that existed at registration time. */
    if (READ_ONCE(object->native_delete_pending))
        return;
    top = whisky_nt_IoGetAttachedDeviceReference(object->native_body);
    if (!top)
        return;
    whisky_nt_KeInitializeEvent(&event, 0, 0);
    irp = whisky_nt_IoBuildSynchronousFsdRequest_impl(
        0x10, top, NULL, 0, NULL, &event, iosb); /* IRP_MJ_SHUTDOWN */
    if (irp) {
        status = whisky_nt_IoCallDriver_dispatch(top, irp, &admitted);
        if (!admitted)
            whisky_nt_IoFreeIrp_impl(irp);
        else if (status == WHISKY_NT_STATUS_PENDING)
            whisky_nt_KeWaitForSingleObject(&event, 0, 0, 0, NULL);
    }
    whisky_nt_ObfDereferenceObject(top);
}

static int whisky_nt_shutdown_io(unsigned long phase)
{
    struct whisky_nt_native_callback_scope scope = {};
    struct whisky_nt_shutdown_entry *entry;
    unsigned long flags;
    struct list_head *queue;
    int result = 0;

    if (phase >= ARRAY_SIZE(whisky_nt_shutdown_queues))
        return -EINVAL;
    queue = &whisky_nt_shutdown_queues[phase];
    mutex_lock(&whisky_nt_shutdown_lock);
    if (phase > whisky_nt_shutdown_next_phase) {
        result = -EINVAL;
        goto unlock;
    }
    if (phase < whisky_nt_shutdown_next_phase)
        goto unlock;

    result = whisky_nt_native_callback_begin(&scope, true);
    if (result)
        goto unlock;
    whisky_nt_xstate_suspend();
    for (;;) {
        spin_lock_irqsave(&whisky_nt_device_lock, flags);
        entry = list_first_entry_or_null(queue, struct whisky_nt_shutdown_entry,
                                         link);
        if (!entry) {
            ++whisky_nt_shutdown_next_phase;
            spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
            break;
        }
        list_del(&entry->link);
        spin_unlock_irqrestore(&whisky_nt_device_lock, flags);
        whisky_nt_shutdown_notify(entry->device);
        whisky_nt_shutdown_put_entry(entry);
    }
    whisky_nt_xstate_resume();
    whisky_nt_native_callback_end(&scope);
unlock:
    mutex_unlock(&whisky_nt_shutdown_lock);
    return result;
}
