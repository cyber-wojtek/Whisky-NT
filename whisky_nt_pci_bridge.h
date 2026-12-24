/* SPDX-License-Identifier: GPL-2.0 */
/* Native enumerator for Linux-owned PCI functions. Included by the executive
 * after the shared PCI transport and PnP helpers have been defined. */

static DEFINE_MUTEX(whisky_nt_linux_pci_lock);

static void whisky_nt_linux_pci_changed(void)
{
    struct whisky_nt_pnp_device_node *node;
    bool changed = false;

    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(node, &whisky_nt_pnp_nodes, node) {
        if ((node->linux_pci_bridge || node->host_pci_bus) && !node->removed) {
            node->invalidated_relations |= BIT(0);
            changed = true;
        }
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    if (changed) {
        atomic64_inc(&whisky_nt_pnp_queue_generation);
        wake_up_all(&whisky_nt_pnp_event_wait);
    }
}

static int whisky_nt_linux_pci_retire(struct pci_dev *device)
{
    struct whisky_nt_pnp_device_node *node, *retired = NULL;
    long completed;

    mutex_lock(&whisky_nt_linux_pci_lock);
    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(node, &whisky_nt_pnp_nodes, node) {
        if (!node->linux_pci_bridge || node->host_pci_device != device ||
            node->removed)
            continue;
        retired = whisky_nt_pnp_node_get(node);
        node->present = false;
        node->removal_pending = true;
        node->removal_attempted = false;
        break;
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    mutex_unlock(&whisky_nt_linux_pci_lock);
    if (!retired)
        return 0;
    whisky_nt_linux_pci_changed();
    completed = wait_event_timeout(whisky_nt_pnp_event_wait,
        READ_ONCE(retired->removed), msecs_to_jiffies(5000));
    whisky_nt_pnp_node_put(retired);
    return completed ? 0 : -EBUSY;
}

static void whisky_nt_linux_pci_device_id(struct pci_dev *device,
                                          char *output, size_t capacity)
{
    if (!device) {
        strscpy(output, "WHISKY\\LINUX_PCI", capacity);
        return;
    }
    scnprintf(output, capacity,
        "WHISKY_LINUX_PCI\\VEN_%04X&DEV_%04X&SUBSYS_%04X%04X&REV_%02X",
        device->vendor, device->device, device->subsystem_device,
        device->subsystem_vendor, device->revision);
}

/* The provider lock serializes concurrent relation queries. The published
 * node list and PDO extension hold independent references, as on the native
 * firmware bus. Failed queries never withdraw previously reported children. */
static struct whisky_nt_pnp_device_node *whisky_nt_linux_pci_get_node(
    struct whisky_nt_pnp_device_node *parent, struct pci_dev *device)
{
    static const u16 root_name[] = u"\\Device\\WhiskyLinuxPci";
    struct whisky_nt_kernel_unicode_string name = {
        .length = sizeof(root_name) - sizeof(u16),
        .maximum_length = sizeof(root_name),
        .buffer = (u16 *)root_name,
    };
    struct whisky_nt_pnp_device_node *node;
    struct whisky_nt_device_object_layout *pdo;
    struct whisky_nt_device_object_extension_layout *extension;
    char device_id[128], instance[32], path[256];
    u16 registry_path[256];
    size_t chars;
    u32 status;

    lockdep_assert_held(&whisky_nt_linux_pci_lock);
    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(node, &whisky_nt_pnp_nodes, node) {
        if (!node->linux_pci_bridge || node->removed ||
            node->host_pci_device != device)
            continue;
        if (node->removal_pending) {
            mutex_unlock(&whisky_nt_pnp_lock);
            return ERR_PTR(-EAGAIN);
        }
        node = whisky_nt_pnp_node_get(node);
        mutex_unlock(&whisky_nt_pnp_lock);
        return node;
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    status = whisky_nt_IoCreateDevice_impl(
        whisky_nt_pnp_driver_object->native_body, 0, device ? NULL : &name,
        0x2a, device ? 0x80 : 0x100, 0, &pdo, NULL, 0);
    if (status)
        return ERR_PTR(status == WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES ?
                       -ENOMEM : -EINVAL);
    node = kzalloc(sizeof(*node), GFP_KERNEL);
    if (!node)
        goto delete_pdo;
    INIT_LIST_HEAD(&node->node);
    INIT_LIST_HEAD(&node->interfaces);
    INIT_LIST_HEAD(&node->device_properties);
    mutex_init(&node->property_lock);
    refcount_set(&node->refs, 1);
    whisky_nt_pnp_native_initialize(node);
    node->device_object = whisky_reference_native_body(pdo, WHISKY_NT_OBJECT_DEVICE);
    node->host_pci_device = pci_dev_get(device);
    if (device)
        node->native.numa_node_index = dev_to_node(&device->dev);
    node->parent_node = whisky_nt_pnp_node_get(parent);
    node->linux_pci_bridge = true;
    node->is_pdo = true;
    node->legacy_bus_type = device ? 5 : 15;
    node->bus_number = device ?
        (pci_domain_nr(device->bus) << 8) | device->bus->number : 0;
    node->slot_number = device ?
        PCI_SLOT(device->devfn) | (PCI_FUNC(device->devfn) << 5) : 0;
    whisky_nt_linux_pci_device_id(device, device_id, sizeof(device_id));
    if (device)
        scnprintf(instance, sizeof(instance), "%04X:%02X:%02X.%X",
            pci_domain_nr(device->bus), device->bus->number,
            PCI_SLOT(device->devfn), PCI_FUNC(device->devfn));
    else
        strscpy(instance, "0", sizeof(instance));
    scnprintf(path, sizeof(path), "%s\\%s", device_id, instance);
    chars = strlen(path);
    node->instance_id = kmalloc_array(chars + 1, sizeof(u16), GFP_KERNEL);
    if (!node->instance_id || !node->device_object)
        goto put_node;
    whisky_nt_ascii_to_utf16(node->instance_id, 0, path);
    node->instance_id[chars] = 0;
    node->instance_length = chars * sizeof(u16);
    chars = whisky_nt_ascii_to_utf16(registry_path, 0,
        "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\");
    chars = whisky_nt_ascii_to_utf16(registry_path, chars, path);
    registry_path[chars] = 0;
    node->registry_key = whisky_registry_namespace_key(
        registry_path, chars * sizeof(u16), true);
    if (!node->registry_key)
        goto put_node;
    extension = pdo->device_object_extension;
    mutex_lock(&whisky_nt_pnp_lock);
    pdo->flags = (pdo->flags | 0x1000) & ~WHISKY_NT_DO_DEVICE_INITIALIZING;
    whisky_nt_pnp_native_publish(node, pdo);
    extension->device_node = node;
    refcount_inc(&node->refs);
    list_add_tail(&node->node, &whisky_nt_pnp_nodes);
    /* The native provider owns these stacks. Function-specific Linux bridge
     * adapters can attach here later, without binding a physical NT driver. */
    node->drivers_bound = true;
    if (!device) {
        node->present = true;
        whisky_nt_pnp_prepare_power(node);
        node->started = true;
        whisky_nt_pnp_native_set_state(node, 0x308);
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    if (!device)
        pr_info("whisky_ntmm: Linux PCI root created node=%px pdo=%px started=%u present=%u\n",
                node, pdo, node->started, node->present);
    return whisky_nt_pnp_node_get(node);
put_node:
    whisky_nt_pnp_node_put(node);
delete_pdo:
    whisky_nt_IoDeleteDevice_impl(pdo);
    return ERR_PTR(-ENOMEM);
}

static u32 whisky_nt_linux_pci_relations(
    struct whisky_nt_pnp_device_node *parent, void **output)
{
    struct whisky_nt_device_relations_layout *relations;
    struct whisky_nt_pnp_device_node *child;
    struct pci_dev *device;
    unsigned long index;
    u32 capacity = 0, count = 0, status = WHISKY_NT_STATUS_SUCCESS;

    mutex_lock(&whisky_nt_linux_pci_lock);
    pci_lock_rescan_remove();
    xa_for_each(&whisky_nt_pci_devices, index, device)
        if (pci_upstream_bridge(device) == parent->host_pci_device)
            ++capacity;
    if (!parent->host_pci_device)
        pr_info("whisky_ntmm: Linux PCI root relation scan parent=%px cache_candidates=%u\n",
                parent, capacity);
    relations = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
        struct_size(relations, objects, capacity), 0x42696350);
    if (!relations) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto unlock;
    }
    relations->count = 0;
    relations->reserved = 0;
    xa_for_each(&whisky_nt_pci_devices, index, device) {
        if (pci_upstream_bridge(device) != parent->host_pci_device ||
            pci_dev_is_disconnected(device))
            continue;
        if (whisky_nt_pci_is_assigned(device))
            continue;
        child = whisky_nt_linux_pci_get_node(parent, device);
        if (IS_ERR(child)) {
            status = PTR_ERR(child) == -ENOMEM ?
                WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                WHISKY_NT_STATUS_INVALID_DEVICE_STATE;
            goto fail;
        }
        relations->objects[count] = child->device_object->native_body;
        whisky_nt_ObfReferenceObject(relations->objects[count++]);
        whisky_nt_pnp_node_put(child);
    }
    relations->count = count;
    *output = relations;
    if (!parent->host_pci_device)
        pr_info("whisky_ntmm: Linux PCI root relations parent=%px reported=%u status=%08x\n",
                parent, count, status);
    goto unlock;
fail:
    while (count)
        whisky_nt_ObfDereferenceObject(relations->objects[--count]);
    whisky_nt_pool_free(relations, 0, false, 0);
unlock:
    pci_unlock_rescan_remove();
    mutex_unlock(&whisky_nt_linux_pci_lock);
    return status;
}

static u32 whisky_nt_linux_pci_query_id(
    struct whisky_nt_pnp_device_node *node, u32 type, void **output)
{
    struct pci_dev *device = node->host_pci_device;
    char text[128];
    size_t chars;
    u16 *value;

    if (type > 3)
        return WHISKY_NT_STATUS_NOT_SUPPORTED;
    if (type == 3) {
        if (device)
            scnprintf(text, sizeof(text), "%04X:%02X:%02X.%X",
                pci_domain_nr(device->bus), device->bus->number,
                PCI_SLOT(device->devfn), PCI_FUNC(device->devfn));
        else
            strscpy(text, "0", sizeof(text));
    } else if (type == 2) {
        if (device)
            scnprintf(text, sizeof(text), "WHISKY_LINUX_PCI\\CC_%06X", device->class);
        else
            strscpy(text, "WHISKY\\LINUX_PCI", sizeof(text));
    } else {
        whisky_nt_linux_pci_device_id(device, text, sizeof(text));
    }
    chars = strlen(text);
    value = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
        (chars + (type == 1 || type == 2 ? 2 : 1)) * sizeof(u16), 0x42696350);
    if (!value)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    whisky_nt_ascii_to_utf16(value, 0, text);
    value[chars] = 0;
    if (type == 1 || type == 2)
        value[chars + 1] = 0;
    *output = value;
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_linux_pci_dispatch(
    struct whisky_nt_pnp_device_node *node, const u8 *stack,
    void *irp, void **output)
{
    u32 incoming = READ_ONCE(*(u32 *)((u8 *)irp + 0x30));
    struct pci_dev *device = node->host_pci_device;

    if (stack[0] == 0 || stack[0] == 2 || stack[0] == 0x12) {
        WRITE_ONCE(*(u64 *)((u8 *)irp + 0x38), 0);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    if (stack[0] != 0x1b)
        return incoming;
    switch (stack[1]) {
    case 0: /* Native bridge stacks never acquire physical BARs or IRQs. */
        if (*(void **)(stack + 8) || *(void **)(stack + 0x10))
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        return device && pci_dev_is_disconnected(device) ?
            WHISKY_NT_STATUS_NO_SUCH_DEVICE : WHISKY_NT_STATUS_SUCCESS;
    case 2: /* Removal is ordered and reference-drained by the PnP manager. */
    case 0x17:
        return WHISKY_NT_STATUS_SUCCESS;
    case 7:
        if (get_unaligned_le32(stack + 8) == 0)
            return whisky_nt_linux_pci_relations(node, output);
        if (get_unaligned_le32(stack + 8) == 4) {
            struct whisky_nt_device_relations_layout *relations =
                whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                    struct_size(relations, objects, 1), 0x42696350);

            if (!relations)
                return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            relations->count = 1;
            relations->reserved = 0;
            relations->objects[0] = node->device_object->native_body;
            whisky_nt_ObfReferenceObject(relations->objects[0]);
            *output = relations;
            return WHISKY_NT_STATUS_SUCCESS;
        }
        return incoming;
    case 9: {
        struct whisky_nt_device_capabilities_layout capabilities = {
            .size = sizeof(capabilities),
            .version = 1,
            .flags = BIT(6) | BIT(8) | BIT(9),
            .address = device ? (PCI_SLOT(device->devfn) << 16) |
                                PCI_FUNC(device->devfn) : U32_MAX,
            .ui_number = U32_MAX,
            .device_state = { 0, 1, 4, 4, 4, 4, 4 },
        };
        struct whisky_nt_device_capabilities_layout *destination =
            *(void **)(stack + 8);
        u16 header[2];

        if (!destination || copy_from_kernel_nofault(header, destination,
                                                     sizeof(header)))
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        if (header[0] < sizeof(capabilities) || header[1] != 1)
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        return whisky_copy_to_kernel_nofault(destination, &capabilities,
                                             sizeof(capabilities)) ?
            WHISKY_NT_STATUS_ACCESS_VIOLATION : WHISKY_NT_STATUS_SUCCESS;
    }
    case 0x0a:
    case 0x0b:
        /* Linux owns physical resource assignments. The bridge enumerator
         * consumes no additional NT hardware resources. */
        WRITE_ONCE(*(u64 *)((u8 *)irp + 0x38), 0);
        return WHISKY_NT_STATUS_SUCCESS;
    case 0x0f: { /* IRP_MN_READ_CONFIG, PCI_WHICHSPACE_CONFIG == 0 */
        u32 offset = get_unaligned_le32(stack + 0x18);
        u32 length = get_unaligned_le32(stack + 0x20);
        u32 transferred;

        if (!device || get_unaligned_le32(stack + 8))
            return WHISKY_NT_STATUS_NOT_SUPPORTED;
        if (pci_dev_is_disconnected(device))
            return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
        transferred = whisky_nt_pci_read_config(node->bus_number,
            node->slot_number, *(void **)(stack + 0x10), offset, length);
        WRITE_ONCE(*(u64 *)((u8 *)irp + 0x38), transferred);
        return transferred == length ? WHISKY_NT_STATUS_SUCCESS :
            WHISKY_NT_STATUS_UNSUCCESSFUL;
    }
    case 0x10: /* Enumeration does not authorize physical writes. */
        WRITE_ONCE(*(u64 *)((u8 *)irp + 0x38), 0);
        return WHISKY_NT_STATUS_ACCESS_DENIED;
    case 0x13:
        return whisky_nt_linux_pci_query_id(node,
            get_unaligned_le32(stack + 8), output);
    case 0x14: /* The bridge has no PNP_DEVICE_STATE flags to add. */
        return WHISKY_NT_STATUS_SUCCESS;
    case 0x15: {
        /* This bus GUID identifies the bridge domain. Physical PCI identity
         * and topology remain in its instance ID and retained host objects. */
        static const guid_t bridge_bus = GUID_INIT(0xe36a21ce, 0xd167, 0x4c09,
            0x99, 0x3c, 0xb8, 0xe0, 0x9d, 0x54, 0x34, 0x7a);
        struct whisky_nt_pnp_bus_information_layout *info =
            whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED, sizeof(*info), 0x42696350);

        if (!info)
            return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        info->bus_type = bridge_bus;
        info->legacy_bus_type = node->legacy_bus_type;
        info->bus_number = node->bus_number;
        *output = info;
        return WHISKY_NT_STATUS_SUCCESS;
    }
    default:
        return incoming;
    }
}

static int whisky_nt_linux_pci_initialize(void)
{
    struct whisky_nt_pnp_device_node *root;
    u32 status;

    mutex_lock(&whisky_nt_linux_pci_lock);
    root = whisky_nt_linux_pci_get_node(NULL, NULL);
    mutex_unlock(&whisky_nt_linux_pci_lock);
    if (IS_ERR(root))
        return PTR_ERR(root);
    pr_info("whisky_ntmm: Linux PCI root initialize node=%px pdo=%px started=%u removed=%u\n",
            root, root->device_object->native_body, root->started, root->removed);
    status = whisky_nt_IoInvalidateDeviceRelations(
        root->device_object->native_body, 0);
    pr_info("whisky_ntmm: Linux PCI root invalidation node=%px status=%08x generation=%lld\n",
            root, status,
            (long long)atomic64_read(&whisky_nt_pnp_queue_generation));
    whisky_nt_pnp_node_put(root);
    return 0;
}
