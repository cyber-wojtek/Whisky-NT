/* SPDX-License-Identifier: GPL-2.0 */
/* Shared PnP identity publication. Exact 19041.2965 evidence is at RVAs
 * 0x7333f0, 0x73ac30, 0x767904, 0x767f84 and 0x732db8. */
static DEFINE_MUTEX(whisky_nt_pnp_identity_lock);

static u32 whisky_nt_pnp_registry_property_data(
    struct whisky_nt_pnp_device_node *node,
    const struct whisky_nt_devprop_key *key, u32 capacity, void *output,
    u32 *required, u32 *type_out)
{
    char text[96];
    u16 path[96];
    struct whisky_nt_object *property;
    struct whisky_registry_value *value;
    guid_t guid;
    u32 type, length, status = WHISKY_NT_STATUS_NOT_FOUND;
    size_t chars;

    memcpy(&guid, key->guid, sizeof(guid));
    scnprintf(text, sizeof(text), "Properties\\{%pUl}\\%04X", &guid,
               key->property_id);
    chars = whisky_nt_ascii_to_utf16(path, 0, text);
    path[chars] = 0;
    property = whisky_registry_namespace_key_from(node->registry_key,
        path, chars * sizeof(u16), false, NULL);
    if (!property)
        return status;
    mutex_lock(&property->registry_values->lock);
    if (property->registry_values->deleted) {
        status = WHISKY_NT_STATUS_KEY_DELETED;
        goto unlock;
    }
    value = whisky_registry_find_value_locked(property->registry_values, u"", 0);
    if (!value)
        goto unlock;
    type = value->type & 0xffff;
    length = value->data_length;
    if ((value->type & 0xffff0000U) != 0xffff0000U) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto unlock;
    }
    if ((required && whisky_copy_to_kernel_nofault(required, &length, sizeof(length))) ||
        (type_out && whisky_copy_to_kernel_nofault(type_out, &type, sizeof(type)))) {
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
        goto unlock;
    }
    if (capacity < length) {
        status = WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
        goto unlock;
    }
    status = length && whisky_copy_to_kernel_nofault(output, value->data, length) ?
        WHISKY_NT_STATUS_ACCESS_VIOLATION : WHISKY_NT_STATUS_SUCCESS;
unlock:
    mutex_unlock(&property->registry_values->lock);
    whisky_object_put(property);
    return status;
}

static u32 whisky_nt_pnp_identity_read_value(struct whisky_nt_object *key,
    const u16 *name, u32 *type, void *data, u32 capacity, u32 *length)
{
    struct whisky_registry_value *value;
    u32 status = WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND;

    *length = 0;
    if (!key || !key->registry_values)
        return status;
    mutex_lock(&key->registry_values->lock);
    if (key->registry_values->deleted) {
        status = WHISKY_NT_STATUS_KEY_DELETED;
        goto unlock;
    }
    value = whisky_registry_find_value_locked(key->registry_values, name,
        whisky_nt_unicode_length(name) * sizeof(u16));
    if (value) {
        *type = value->type;
        *length = value->data_length;
        if (value->data_length > capacity) {
            status = WHISKY_NT_STATUS_BUFFER_OVERFLOW;
        } else {
            memcpy(data, value->data, value->data_length);
            status = WHISKY_NT_STATUS_SUCCESS;
        }
    }
unlock:
    mutex_unlock(&key->registry_values->lock);
    return status;
}

static u32 whisky_nt_pnp_identity_write_value(struct whisky_nt_object *key,
    const u16 *name, u32 type, const void *data, u32 length)
{
    struct whisky_registry_value *value = whisky_registry_new_value(name,
        whisky_nt_unicode_length(name) * sizeof(u16), type);

    if (!value)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    value->data = kmemdup(data, length, GFP_KERNEL);
    value->data_length = length;
    if (!value->data) {
        whisky_registry_value_put(value);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    return whisky_registry_replace_values(key, &value, 1);
}

static u32 whisky_nt_pnp_capture_capabilities(
    struct whisky_nt_device_object_layout *device,
    struct whisky_nt_device_capabilities_layout *capabilities)
{
    void *irp;
    u8 *stack;
    u32 status;

    *capabilities = (struct whisky_nt_device_capabilities_layout){
        .size = sizeof(*capabilities), .version = 1,
        .address = U32_MAX, .ui_number = U32_MAX,
    };
    irp = whisky_nt_IoAllocateIrp(device->stack_size, 0);
    if (!irp)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    stack = whisky_nt_irp_next_stack(irp);
    stack[0] = 0x1b;
    stack[1] = 9;
    *(void **)(stack + 8) = capabilities;
    *(u32 *)((u8 *)irp + 0x30) = WHISKY_NT_STATUS_NOT_SUPPORTED;
    status = whisky_nt_IoSynchronousCallDriver(device, irp);
    whisky_nt_IoFreeIrp(irp);
    return status;
}

static u32 whisky_nt_pnp_parent_prefix(
    struct whisky_nt_pnp_device_node *parent, u16 **output)
{
    static const u16 enum_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Enum";
    struct whisky_nt_object *enum_key;
    u8 data[0x42 - 12];
    u32 type = 0, length = 0;
    u32 hash = 0, product, magnitude, next = 0;
    s32 reduced;
    char text[64];
    u16 prefix[32], counter_name[64];
    size_t chars;
    u32 status;

    lockdep_assert_held(&whisky_nt_pnp_identity_lock);
    if (!parent || !parent->instance_id || !parent->registry_key)
        return WHISKY_NT_STATUS_INVALID_DEVICE_STATE;
    status = whisky_nt_pnp_identity_read_value(parent->registry_key,
        u"UniqueParentID", &type, data, 4, &length);
    if (status == WHISKY_NT_STATUS_SUCCESS) {
        if (type != 4 || length != 4) {
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
        scnprintf(text, sizeof(text), "%x", get_unaligned_le32(data));
        goto capture;
    }
    status = whisky_nt_pnp_identity_read_value(parent->registry_key,
        u"ParentIdPrefix", &type, data, sizeof(data), &length);
    if (status == WHISKY_NT_STATUS_SUCCESS) {
        u16 *value = (u16 *)data;
        size_t terminator = 0;

        if (type != 1 || length < sizeof(u16) || (length & 1))
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        while (terminator < length / sizeof(u16) && value[terminator])
            ++terminator;
        if (terminator == length / sizeof(u16))
            return WHISKY_NT_STATUS_INVALID_PARAMETER;
        *output = kmemdup(data, (terminator + 1) * sizeof(u16), GFP_KERNEL);
        return *output ? WHISKY_NT_STATUS_SUCCESS :
                         WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }

    for (u32 index = 0; index < parent->instance_length / sizeof(u16); ++index)
        hash = hash * 37 + whisky_nt_upcase_character(parent->instance_id[index]);
    product = hash * 0x12b9b0a5U;
    magnitude = (s32)product < 0 ? 0U - product : product;
    reduced = (s32)magnitude % 1000000007;
    scnprintf(text, sizeof(text), "NextParentID.%x.%x", (u32)reduced,
               parent->native.level);
    chars = whisky_nt_ascii_to_utf16(counter_name, 0, text);
    counter_name[chars] = 0;
    enum_key = whisky_registry_namespace_key(enum_path,
        sizeof(enum_path) - sizeof(u16), true);
    if (!enum_key)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    status = whisky_nt_pnp_identity_read_value(enum_key, counter_name,
                                               &type, data, 4, &length);
    if (status == WHISKY_NT_STATUS_SUCCESS && type == 4 && length == 4)
        next = get_unaligned_le32(data);
    ++next;
    status = whisky_nt_pnp_identity_write_value(enum_key, counter_name,
                                                4, &next, sizeof(next));
    whisky_object_put(enum_key);
    if ((s32)status < 0)
        return status;
    scnprintf(text, sizeof(text), "%x&%x&%x", parent->native.level,
               (u32)reduced, next - 1);
    chars = whisky_nt_ascii_to_utf16(prefix, 0, text);
    prefix[chars] = 0;
    status = whisky_nt_pnp_identity_write_value(parent->registry_key,
        u"ParentIdPrefix", 1, prefix, (chars + 1) * sizeof(u16));
    if ((s32)status < 0)
        return status;
capture:
    chars = whisky_nt_ascii_to_utf16(prefix, 0, text);
    prefix[chars] = 0;
    *output = kmemdup(prefix, (chars + 1) * sizeof(u16), GFP_KERNEL);
    return *output ? WHISKY_NT_STATUS_SUCCESS :
                     WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
}

static u32 whisky_nt_pnp_publish_instance(
    struct whisky_nt_pnp_device_node *node, u16 **ids, u32 *lengths,
    const struct whisky_nt_device_capabilities_layout *capabilities,
    bool globally_unique)
{
    static const u16 enum_path[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\";
    struct whisky_nt_pnp_device_node *other;
    struct whisky_nt_object *key = NULL;
    u16 *prefix = NULL, *instance = NULL, *path = NULL, *bus_id = NULL;
    size_t device_chars = lengths[0] / sizeof(u16) - 1;
    size_t bus_chars = ids[3] ? lengths[3] / sizeof(u16) - 1 : 0;
    size_t prefix_chars = 0, chars, offset;
    bool duplicate_unique_id = false;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    mutex_lock(&whisky_nt_pnp_identity_lock);
    if (node->instance_id)
        goto publish_capabilities;
    if (globally_unique && !ids[3]) {
        status = WHISKY_NT_STATUS_NOT_SUPPORTED;
        goto out;
    }
build:
    if (!globally_unique) {
        status = whisky_nt_pnp_parent_prefix(node->parent_node, &prefix);
        if ((s32)status < 0)
            goto out;
        prefix_chars = whisky_nt_unicode_length(prefix);
    }
    chars = device_chars + 1 + prefix_chars + bus_chars +
            (prefix && ids[3] ? 1 : 0);
    if (chars > 0x7ffe / sizeof(u16) - ARRAY_SIZE(enum_path)) {
        status = 0xc0040038U; /* STATUS_PNP_INVALID_ID */
        goto out;
    }
    instance = kmalloc_array(chars + 1, sizeof(u16), GFP_KERNEL);
    path = kmalloc_array(ARRAY_SIZE(enum_path) + chars, sizeof(u16), GFP_KERNEL);
    if (ids[3])
        bus_id = kmemdup(ids[3], lengths[3], GFP_KERNEL);
    if (!instance || !path || (ids[3] && !bus_id)) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    memcpy(instance, ids[0], device_chars * sizeof(u16));
    offset = device_chars;
    instance[offset++] = '\\';
    if (prefix) {
        memcpy(instance + offset, prefix, prefix_chars * sizeof(u16));
        offset += prefix_chars;
        if (ids[3])
            instance[offset++] = '&';
    }
    if (ids[3])
        memcpy(instance + offset, ids[3], lengths[3]);
    instance[chars] = 0;
    mutex_lock(&whisky_nt_pnp_lock);
    list_for_each_entry(other, &whisky_nt_pnp_nodes, node) {
        if (other == node || other->removed || !other->instance_id ||
            !whisky_registry_unicode_equal(other->instance_id, other->instance_length,
                                           instance, chars * sizeof(u16)))
            continue;
        if (!globally_unique)
            whisky_nt_KeBugCheckEx(0xca, 1,
                (unsigned long)node->device_object->native_body,
                (unsigned long)other->device_object->native_body, 0);
        node->native.problem = 0x2a;
        mutex_unlock(&whisky_nt_pnp_lock);
        globally_unique = false;
        duplicate_unique_id = true;
        kfree(instance);
        kfree(path);
        kfree(bus_id);
        instance = path = bus_id = NULL;
        goto build;
    }
    mutex_unlock(&whisky_nt_pnp_lock);
    memcpy(path, enum_path, sizeof(enum_path) - sizeof(u16));
    memcpy(path + ARRAY_SIZE(enum_path) - 1, instance, (chars + 1) * sizeof(u16));
    key = whisky_registry_namespace_key(path,
        (ARRAY_SIZE(enum_path) - 1 + chars) * sizeof(u16), true);
    if (!key) {
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    mutex_lock(&whisky_nt_pnp_lock);
    if (node->removed || node->removal_pending) {
        mutex_unlock(&whisky_nt_pnp_lock);
        status = WHISKY_NT_STATUS_NO_SUCH_DEVICE;
        goto out;
    }
    node->instance_id = instance;
    node->instance_length = chars * sizeof(u16);
    instance = NULL;
    node->bus_instance_id = bus_id;
    node->bus_instance_length = bus_chars * sizeof(u16);
    bus_id = NULL;
    node->registry_key = key;
    key = NULL;
    whisky_nt_pnp_native_publish(node, node->device_object->native_body);
    mutex_unlock(&whisky_nt_pnp_lock);
publish_capabilities:
    mutex_lock(&whisky_nt_pnp_lock);
    node->capabilities = *capabilities;
    if (duplicate_unique_id)
        node->capabilities.flags &= ~BIT(6);
    node->native.capability_flags = node->capabilities.flags;
    if (node->native.state == 0x301)
        whisky_nt_pnp_native_set_state(node, 0x302);
    mutex_unlock(&whisky_nt_pnp_lock);
out:
    whisky_object_put(key);
    kfree(instance);
    kfree(path);
    kfree(bus_id);
    kfree(prefix);
    mutex_unlock(&whisky_nt_pnp_identity_lock);
    return status;
}

static u32 whisky_nt_pnp_publish_capabilities(
    struct whisky_nt_pnp_device_node *node)
{
    const struct whisky_nt_device_capabilities_layout *caps = &node->capabilities;
    const u16 *names[] = { u"Capabilities", u"UINumber", u"Address" };
    u32 flags = caps->flags;
    u32 values[] = {
        ((((flags >> 4 & 0x10000) | (flags & 0xc000)) >> 4 |
          (flags >> 13 & 8) | (flags & 0x3fc)) >> 2),
        caps->ui_number, caps->address,
    };

    for (unsigned int index = 0; index < ARRAY_SIZE(values); ++index) {
        u32 status;

        if (index && values[index] == U32_MAX) {
            status = whisky_registry_delete_value(node->registry_key->registry_values,
                names[index], whisky_nt_unicode_length(names[index]) * sizeof(u16));
            if (status == WHISKY_NT_STATUS_OBJECT_NAME_NOT_FOUND)
                status = WHISKY_NT_STATUS_SUCCESS;
        } else {
            status = whisky_nt_pnp_identity_write_value(node->registry_key,
                names[index], 4, &values[index], sizeof(u32));
        }
        if ((s32)status < 0)
            return status;
    }
    return WHISKY_NT_STATUS_SUCCESS;
}
