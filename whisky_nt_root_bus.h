/* SPDX-License-Identifier: GPL-2.0 */
/* Registry-backed native root bus. Target evidence: IoReportRootDevice
 * 0x7c3ba0, enumeration 0x747f2c/0x748194 and dispatch 0x748b90. */
static DEFINE_MUTEX(whisky_nt_root_bus_lock);

struct whisky_nt_root_instance {
    struct list_head link;
    struct whisky_nt_object *key;
    u16 *path;
    u16 length;
};

static const u16 whisky_nt_enum_prefix[] =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\";

static u32 whisky_nt_root_rollback_key(struct whisky_nt_object *key)
{
    struct whisky_nt_object *child;
    u32 status;

    for (;;) {
        child = NULL;
        mutex_lock(&whisky_nt_namespace_lock);
        if (!list_empty(&key->children))
            child = whisky_object_get(list_first_entry(&key->children,
                struct whisky_nt_object, namespace_node));
        mutex_unlock(&whisky_nt_namespace_lock);
        if (!child)
            break;
        status = whisky_nt_root_rollback_key(child);
        whisky_object_put(child);
        if ((s32)status < 0)
            return status;
    }
    return whisky_registry_delete_key_object(key);
}

static void whisky_nt_root_changed(void)
{
    struct whisky_nt_pnp_device_node *node;

    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(node, &whisky_nt_pnp_nodes, node)
        if (node->root_enumerator && !node->removed)
            node->invalidated_relations |= BIT(0);
    mutex_unlock(&whisky_nt_pnp_lock);
    whisky_nt_pnp_wake_worker();
}

static struct whisky_nt_pnp_device_node *whisky_nt_root_get_node(
    struct whisky_nt_pnp_device_node *parent, const u16 *instance,
    u16 length, struct whisky_nt_object *key)
{
    struct whisky_nt_pnp_device_node *node;
    struct whisky_nt_device_object_layout *pdo;
    struct whisky_nt_device_object_extension_layout *extension;
    u32 status;

    lockdep_assert_held(&whisky_nt_root_bus_lock);
    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(node, &whisky_nt_pnp_nodes, node)
        if ((node->root_enumerator || node->root_enumerated) &&
            !node->removed && node->instance_id &&
            whisky_registry_unicode_equal(node->instance_id, node->instance_length,
                                            instance, length)) {
            node = whisky_nt_pnp_node_get(node);
            mutex_unlock(&whisky_nt_pnp_lock);
            return node;
        }
    mutex_unlock(&whisky_nt_pnp_lock);
    status = whisky_nt_IoCreateDevice_impl(whisky_nt_pnp_driver_object->native_body,
        parent ? 4 : 0, NULL, 4, 0x80, 0, &pdo, NULL, 0);
    if (status)
        return ERR_PTR(status == WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES ? -ENOMEM : -EINVAL);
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
    node->registry_key = whisky_object_get(key);
    node->instance_id = kmalloc(length + sizeof(u16), GFP_KERNEL);
    if (!node->device_object || !node->registry_key || !node->instance_id)
        goto put_node;
    memcpy(node->instance_id, instance, length);
    node->instance_id[length / sizeof(u16)] = 0;
    node->instance_length = length;
    node->parent_node = whisky_nt_pnp_node_get(parent);
    node->root_enumerator = !parent;
    node->root_enumerated = !!parent;
    node->is_pdo = true;
    node->legacy_bus_type = U32_MAX;
    node->bus_number = U32_MAX;
    node->slot_number = U32_MAX;
    extension = pdo->device_object_extension;
    mutex_lock(&whisky_nt_pnp_lock);
    pdo->flags = (pdo->flags | 0x1000) & ~WHISKY_NT_DO_DEVICE_INITIALIZING;
    whisky_nt_pnp_native_publish(node, pdo);
    extension->device_node = node;
    if (parent)
        extension->extension_flags |= 0x10;
    node->native.flags |= parent ? 0x11 : 0x131;
    refcount_inc(&node->refs);
    list_add_tail(&node->node, &whisky_nt_pnp_nodes);
    whisky_nt_pnp_native_set_state(node, parent ? 0x302 : 0x308);
    if (!parent) {
        node->native.numa_node_index = U32_MAX - 1;
        node->drivers_bound = true;
        node->started = true;
        node->present = true;
        whisky_nt_pnp_prepare_power(node);
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    return whisky_nt_pnp_node_get(node);
put_node:
    whisky_nt_pnp_node_put(node);
delete_pdo:
    whisky_nt_IoDeleteDevice_impl(pdo);
    return ERR_PTR(-ENOMEM);
}

static u32 whisky_nt_root_snapshot(struct list_head *instances)
{
    static const u16 root_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT";
    struct whisky_nt_object *root, *device, *key;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    root = whisky_registry_namespace_key(root_path, sizeof(root_path) - 2, false);
    if (!root)
        return WHISKY_NT_STATUS_SUCCESS;
    mutex_lock(&whisky_nt_namespace_lock);
    list_for_each_entry(device, &root->children, namespace_node) {
        if (device->type != WHISKY_NT_OBJECT_KEY)
            continue;
        list_for_each_entry(key, &device->children, namespace_node) {
            struct whisky_nt_root_instance *entry;
            u16 *path;
            u32 length;

            if (key->type != WHISKY_NT_OBJECT_KEY)
                continue;
            entry = kzalloc(sizeof(*entry), GFP_KERNEL);
            if (!entry) {
                status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                goto unlock;
            }
            status = whisky_registry_capture_key_name_locked(key, &path, &length);
            if ((s32)status < 0) {
                kfree(entry);
                goto unlock;
            }
            entry->length = length - (sizeof(whisky_nt_enum_prefix) - 2);
            entry->path = kmalloc(entry->length + 2, GFP_KERNEL);
            if (!entry->path) {
                kfree(path);
                kfree(entry);
                status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
                goto unlock;
            }
            memcpy(entry->path, (u8 *)path + sizeof(whisky_nt_enum_prefix) - 2,
                   entry->length);
            entry->path[entry->length / 2] = 0;
            entry->key = whisky_object_get(key);
            list_add_tail(&entry->link, instances);
            kfree(path);
        }
    }
unlock:
    mutex_unlock(&whisky_nt_namespace_lock);
    whisky_object_put(root);
    return status;
}

static u32 whisky_nt_root_relations(struct whisky_nt_pnp_device_node *parent,
                                     void **output)
{
    LIST_HEAD(instances);
    struct whisky_nt_root_instance *entry, *next;
    struct whisky_nt_device_relations_layout *relations = NULL;
    struct whisky_nt_pnp_device_node *child;
    u32 capacity = 0, count = 0, status;

    mutex_lock(&whisky_nt_root_bus_lock);
    status = whisky_nt_root_snapshot(&instances);
    if ((s32)status < 0)
        goto out;
    list_for_each_entry(entry, &instances, link)
        ++capacity;
    relations = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
        struct_size(relations, objects, capacity), 0x64647050);
    if (!relations) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    list_for_each_entry(entry, &instances, link) {
        u32 type = 0, length = 0, phantom = 0;

        status = whisky_nt_pnp_identity_read_value(entry->key, u"Phantom",
            &type, &phantom, sizeof(phantom), &length);
        if (status == WHISKY_NT_STATUS_SUCCESS && type == 4 && length == 4 && phantom)
            continue;
        child = whisky_nt_root_get_node(parent, entry->path, entry->length, entry->key);
        if (IS_ERR(child)) {
            status = PTR_ERR(child) == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                                               WHISKY_NT_STATUS_INVALID_PARAMETER;
            goto out;
        }
        relations->objects[count] = child->device_object->native_body;
        whisky_nt_ObfReferenceObject(relations->objects[count++]);
        whisky_nt_pnp_node_put(child);
    }
    relations->count = count;
    relations->reserved = 0;
    pr_info("whisky_ntmm: Registry root BusRelations count=%u\n", count);
    *output = relations;
    relations = NULL;
    status = WHISKY_NT_STATUS_SUCCESS;
out:
    if (relations) {
        while (count)
            whisky_nt_ObfDereferenceObject(relations->objects[--count]);
        whisky_nt_pool_free(relations, 0, false, 0);
    }
    list_for_each_entry_safe(entry, next, &instances, link) {
        list_del(&entry->link);
        whisky_object_put(entry->key);
        kfree(entry->path);
        kfree(entry);
    }
    mutex_unlock(&whisky_nt_root_bus_lock);
    return status;
}

static u32 whisky_nt_root_registry_output(struct whisky_nt_object *key,
    const u16 *name, u32 expected_type, void **output)
{
    struct whisky_registry_value *value;
    u32 status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;

    if (!key)
        return status;
    mutex_lock(&key->registry_values->lock);
    if (key->registry_values->deleted) {
        status = WHISKY_NT_STATUS_KEY_DELETED;
        goto unlock;
    }
    value = whisky_registry_find_value_locked(key->registry_values, name,
        whisky_nt_unicode_length(name) * sizeof(u16));
    if (!value)
        goto unlock;
    if (value->type != expected_type) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto unlock;
    }
    if (!value->data_length) {
        status = WHISKY_NT_STATUS_SUCCESS;
        goto unlock;
    }
    *output = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                      value->data_length, 0x64647050);
    if (!*output) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto unlock;
    }
    memcpy(*output, value->data, value->data_length);
    if (expected_type == 7) {
        u16 *id = *output;
        bool previous_zero = false;

        for (u32 index = 0; index < value->data_length / sizeof(u16); ++index) {
            if (!id[index]) {
                if (previous_zero)
                    break;
                previous_zero = true;
            } else {
                previous_zero = false;
                if (id[index] < 0x20 || id[index] > 0x7f || id[index] == ',')
                    id[index] = '?';
            }
        }
    }
    status = WHISKY_NT_STATUS_SUCCESS;
unlock:
    mutex_unlock(&key->registry_values->lock);
    return status;
}

static u32 whisky_nt_root_dispatch(struct whisky_nt_pnp_device_node *node,
    const u8 *stack, void *irp, void **output)
{
    u32 incoming = READ_ONCE(*(u32 *)((u8 *)irp + 0x30));
    u32 type = get_unaligned_le32(stack + 8);

    if (stack[0] != 0x1b)
        return incoming;
    switch (stack[1]) {
    case 0:
    case 1:
    case 2:
    case 3:
    case 6:
    case 0x16:
        return WHISKY_NT_STATUS_SUCCESS;
    case 4:
    case 5:
        return WHISKY_NT_STATUS_UNSUCCESSFUL;
    case 7:
        if (node->root_enumerator && !type)
            return whisky_nt_root_relations(node, output);
        if (type == 4) {
            struct whisky_nt_device_relations_layout *relations =
                whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                    struct_size(relations, objects, 1), 0x64647050);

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
        struct whisky_nt_device_capabilities_layout capabilities;
        void *destination = *(void **)(stack + 8);
        u32 value_type = 0, length = 0, ui_number;

        if (copy_from_kernel_nofault(&capabilities, destination, sizeof(capabilities)))
            return WHISKY_NT_STATUS_ACCESS_VIOLATION;
        capabilities.size = sizeof(capabilities);
        capabilities.version = 1;
        if (node->root_enumerator) {
            capabilities.flags |= 0x1c0;
            capabilities.ui_number = 0;
        }
        capabilities.device_state[0] = 0;
        capabilities.device_state[1] = 1;
        for (unsigned int index = 2; index < ARRAY_SIZE(capabilities.device_state); ++index)
            capabilities.device_state[index] = 4;
        if (capabilities.ui_number == U32_MAX &&
            !whisky_nt_pnp_identity_read_value(node->registry_key, u"UINumber",
                &value_type, &ui_number, sizeof(ui_number), &length) &&
            value_type == 4 && length == sizeof(ui_number))
            capabilities.ui_number = ui_number;
        return whisky_copy_to_kernel_nofault(destination, &capabilities,
            sizeof(capabilities)) ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                                   WHISKY_NT_STATUS_SUCCESS;
    }
    case 0x0a:
    case 0x0b: {
        static const u16 log_conf[] = u"LogConf";
        struct whisky_nt_object *key = whisky_registry_namespace_key_from(
            node->registry_key, log_conf, sizeof(log_conf) - 2, false, NULL);
        u32 status = whisky_nt_root_registry_output(key,
            stack[1] == 0x0a ? u"BootConfig" : u"BasicConfigVector",
            stack[1] == 0x0a ? 8 : 10, output);

        whisky_object_put(key);
        return status == WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND ?
            WHISKY_NT_STATUS_SUCCESS : status;
    }
    case 0x13: {
        u16 *value;
        size_t chars = node->instance_length / sizeof(u16);
        size_t first = 0, second;
        u32 status;

        if (node->root_enumerator || ((s32)incoming >= 0 &&
            READ_ONCE(*(u64 *)((u8 *)irp + 0x38))))
            return incoming;
        if (type == 1 || type == 2) {
            if (incoming != WHISKY_NT_STATUS_NOT_SUPPORTED)
                return incoming;
            status = whisky_nt_root_registry_output(node->registry_key,
                type == 1 ? u"HardwareID" : u"CompatibleIDs", 7, output);
            return status == WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND ? incoming : status;
        }
        if (type == 5) {
            static const u16 container[] = u"{00000000-0000-0000-FFFF-FFFFFFFFFFFF}";

            value = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
                                            sizeof(container), 0x64647050);
            if (!value)
                return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            memcpy(value, container, sizeof(container));
            *output = value;
            return WHISKY_NT_STATUS_SUCCESS;
        }
        if (type != 0 && type != 3)
            return incoming;
        while (first < chars && node->instance_id[first] != '\\')
            ++first;
        second = first + 1;
        while (second < chars && node->instance_id[second] != '\\')
            ++second;
        first = type == 3 ? second + 1 : 0;
        chars = type == 3 ? chars - first : second;
        value = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED,
            (chars + 1) * sizeof(u16), 0x64647050);
        if (!value)
            return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        memcpy(value, node->instance_id + first, chars * sizeof(u16));
        value[chars] = 0;
        *output = value;
        return WHISKY_NT_STATUS_SUCCESS;
    }
    default:
        return incoming;
    }
}

static int whisky_nt_root_initialize(void)
{
    static const u16 instance[] = u"HTREE\\ROOT\\0";
    static const u16 path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\HTREE\\ROOT\\0";
    struct whisky_nt_pnp_device_node *root;
    struct whisky_nt_object *key;

    key = whisky_registry_namespace_key(path, sizeof(path) - 2, true);
    if (!key)
        return -ENOMEM;
    mutex_lock(&whisky_nt_root_bus_lock);
    root = whisky_nt_root_get_node(NULL, instance, sizeof(instance) - 2, key);
    mutex_unlock(&whisky_nt_root_bus_lock);
    whisky_object_put(key);
    if (IS_ERR(root))
        return PTR_ERR(root);
    whisky_nt_pnp_node_put(root);
    whisky_nt_root_changed();
    pr_info("whisky_ntmm: Registry root enumerator initialized\n");
    return 0;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_IoReportRootDevice(void *driver_body)
{
    static const u16 property_path[] =
        u"Properties\\{80497100-8c73-48b9-aad9-ce387e19c56e}\\0002";
    struct whisky_nt_object *driver_object, *key = NULL, *property = NULL;
    struct whisky_nt_driver_extension_layout *extension;
    struct whisky_nt_driver_object_layout *driver;
    struct whisky_registry_value *values[3] = {};
    const u16 *names[] = { u"HardwareID", u"ConfigFlags", u"Service" };
    u16 instance[205] = {}, full_path[272], hardware_id[202] = {};
    u16 service_chars, chars;
    u32 status = WHISKY_NT_STATUS_INVALID_PARAMETER, config_flags = 0x20;
    const u8 reported = 0xff;
    bool created = false;

    whisky_nt_xstate_suspend();
    driver_object = whisky_reference_native_body(driver_body, WHISKY_NT_OBJECT_DRIVER);
    if (!driver_object)
        goto out;
    driver = driver_object->native_body;
    extension = driver->driver_extension;
    if (!extension || !extension->service_key_name.buffer)
        goto put_driver;
    service_chars = extension->service_key_name.length / sizeof(u16);
    if (service_chars + 5 > 199) {
        status = 0xc0000033U; /* STATUS_OBJECT_NAME_INVALID */
        goto put_driver;
    }
    memcpy(instance, u"ROOT\\", 10);
    memcpy(instance + 5, extension->service_key_name.buffer,
           extension->service_key_name.length);
    chars = 5 + service_chars;
    memcpy(hardware_id, instance, chars * sizeof(u16));
    memcpy(instance + chars, u"\\0000", 12);
    chars += 5;
    memcpy(full_path, whisky_nt_enum_prefix, sizeof(whisky_nt_enum_prefix) - 2);
    memcpy(full_path + ARRAY_SIZE(whisky_nt_enum_prefix) - 1,
           instance, (chars + 1) * sizeof(u16));

    mutex_lock(&whisky_nt_root_bus_lock);
    key = whisky_registry_namespace_key(full_path,
        (ARRAY_SIZE(whisky_nt_enum_prefix) - 1 + chars) * sizeof(u16), false);
    if (key) {
        status = WHISKY_NT_STATUS_SUCCESS;
        goto unlock;
    }
    for (unsigned int index = 0; index < ARRAY_SIZE(values); ++index) {
        values[index] = whisky_registry_new_value(names[index],
            whisky_nt_unicode_length(names[index]) * sizeof(u16), index == 0 ? 7 :
                                                                          index == 1 ? 4 : 1);
        if (!values[index])
            goto nomem;
        values[index]->data_length = index == 0 ? (5 + service_chars + 2) * 2 :
            index == 1 ? sizeof(config_flags) : extension->service_key_name.length + 2;
        values[index]->data = kmemdup(index == 0 ? (void *)hardware_id :
            index == 1 ? (void *)&config_flags : extension->service_key_name.buffer,
            values[index]->data_length, GFP_KERNEL);
        if (!values[index]->data)
            goto nomem;
    }
    key = whisky_registry_namespace_key(full_path,
        (ARRAY_SIZE(whisky_nt_enum_prefix) - 1 + chars) * sizeof(u16), true);
    if (!key)
        goto nomem;
    created = true;
    status = whisky_registry_replace_values(key, values, ARRAY_SIZE(values));
    memset(values, 0, sizeof(values));
    if ((s32)status < 0)
        goto unlock;
    property = whisky_registry_namespace_key_from(key, property_path,
        sizeof(property_path) - 2, true, NULL);
    if (!property)
        goto nomem;
    status = whisky_nt_pnp_identity_write_value(property, u"", 0xffff0011U,
                                                &reported, sizeof(reported));
    if ((s32)status >= 0)
        WRITE_ONCE(driver->flags, READ_ONCE(driver->flags) | 0x800);
    goto unlock;
nomem:
    status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
unlock:
    if ((s32)status < 0 && created) {
        u32 rollback_status = whisky_nt_root_rollback_key(key);

        if ((s32)rollback_status < 0)
            pr_err("whisky_ntmm: root report Registry rollback failed status=%08x original=%08x\n",
                   rollback_status, status);
    }
    mutex_unlock(&whisky_nt_root_bus_lock);
    for (unsigned int index = 0; index < ARRAY_SIZE(values); ++index)
        whisky_registry_value_put(values[index]);
    if ((s32)status >= 0 && created)
        whisky_nt_root_changed();
    whisky_object_put(property);
    whisky_object_put(key);
put_driver:
    whisky_object_put(driver_object);
out:
    whisky_nt_xstate_resume();
    return status;
}
