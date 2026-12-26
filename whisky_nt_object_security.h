/* SPDX-License-Identifier: GPL-2.0 */
/* Shared descriptor mutation, derived from the exact 19041.2965 kernel.
 * SeSetSecurityDescriptorInfo: 0x5f64a0 / 0x5f64f0.
 * Default/device publication: 0x5f5510 / 0x7670dc. */
struct whisky_nt_security_snapshot {
    refcount_t references;
    u32 length;
    u8 descriptor[] __aligned(16);
};

static void whisky_nt_security_snapshot_put(struct whisky_nt_security_snapshot *snapshot)
{
    if (snapshot && refcount_dec_and_test(&snapshot->references))
        kfree(snapshot);
}

/*
 * SeAssignSecurity 0x7046d0 and RtlpNewSecurityObject 0x602be0.
 * A parentless leaf with a primary subject can select the token's defaults
 * and use a plain DACL and at most one effective mandatory label.
 */
static u32 whisky_nt_assign_leaf_security(
    struct whisky_nt_security_descriptor_relative *explicit,
    const struct whisky_nt_token *token, const u32 mapping[4], void **output)
{
    struct whisky_nt_security_descriptor_absolute assigned = {
        .revision = WHISKY_NT_SECURITY_DESCRIPTOR_REVISION,
        .control = WHISKY_NT_SD_DACL_PRESENT,
        .owner = (unsigned long)token->default_owner,
        .group = (unsigned long)token->primary_group,
    };
    struct {
        struct whisky_nt_acl_header acl;
        struct whisky_nt_ace_header ace;
        struct whisky_nt_sid sid;
    } label = { .acl = { .revision = 2, .ace_count = 1 },
                .ace = { .type = 17, .mask = 1 } };
    static const u8 mandatory_authority[] = { 0, 0, 0, 0, 0, 16 };
    const struct whisky_nt_acl_header *dacl = token->default_dacl;
    struct whisky_nt_acl_header *explicit_dacl = NULL;
    const struct whisky_nt_sid *integrity = token->integrity_sid;
    const struct whisky_nt_sid *label_sid = NULL;
    struct whisky_nt_security_descriptor_relative *result;
    u32 length, status, dacl_used = 0;
    u32 integrity_level;

    if (!token->default_owner || !token->primary_group || !integrity ||
        !integrity->subauthority_count)
        return WHISKY_NT_STATUS_NOT_SUPPORTED;
    integrity_level = le32_to_cpu(integrity->subauthority[0]);
    if (explicit) {
        const struct whisky_nt_acl_header *sacl;

        if (explicit->owner || explicit->group ||
            (explicit->control & ~(WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE | 0x14)))
            return WHISKY_NT_STATUS_NOT_SUPPORTED;
        if (explicit->control & WHISKY_NT_SD_DACL_PRESENT) {
            if (explicit->dacl)
                explicit_dacl = (void *)((u8 *)explicit + explicit->dacl);
            dacl = explicit_dacl;
        }
        sacl = (explicit->control & 0x10) && explicit->sacl ?
               (const void *)((const u8 *)explicit + explicit->sacl) : NULL;
        if (sacl) {
            const struct whisky_nt_ace_header *ace = (const void *)(sacl + 1);

            if (sacl->ace_count != 1 || sacl->revision != 2 ||
                ace->type != 17 || ace->flags)
                return WHISKY_NT_STATUS_NOT_SUPPORTED;
            label_sid = (const void *)(ace + 1);
            if (label_sid->subauthority_count != 1 || ace->mask & ~7U ||
                memcmp(label_sid->identifier_authority, mandatory_authority,
                       sizeof(mandatory_authority)))
                return WHISKY_NT_STATUS_INVALID_PARAMETER;
            label.ace.mask = ace->mask;
            assigned.control |= 0x0800;
        }
    }

    if (!label_sid && integrity_level < 0x2000)
        label_sid = integrity;
    if (label_sid) {
        u32 sid_length = whisky_nt_RtlLengthSid(label_sid);

        memcpy(&label.sid, label_sid, sid_length);
        label.ace.size = sizeof(label.ace) + sid_length;
        label.acl.size = sizeof(label.acl) + label.ace.size;
        assigned.control |= 0x10;
        assigned.sacl = (unsigned long)&label;
    }
    if (dacl) {
        const u8 *cursor = (const void *)(dacl + 1);

        if (!whisky_nt_acl_find_end(dacl, dacl->size, &dacl_used))
            return WHISKY_NT_STATUS_INVALID_ACL;
        for (u32 index = 0; index < dacl->ace_count; ++index) {
            const struct whisky_nt_ace_header *ace = (const void *)cursor;
            const struct whisky_nt_sid *sid = (const void *)(ace + 1);

            if (ace->type > 1 || ace->flags ||
                !memcmp(sid->identifier_authority,
                        (const u8[]){0, 0, 0, 0, 0, 3}, 6))
                return WHISKY_NT_STATUS_NOT_SUPPORTED;
            cursor += ace->size;
        }
    }
    if (explicit_dacl)
        explicit_dacl->size = dacl_used;
    assigned.dacl = (unsigned long)dacl;
    length = whisky_nt_RtlLengthSecurityDescriptor(&assigned) - sizeof(assigned) +
             sizeof(*result);
    result = whisky_nt_pool_allocate(WHISKY_NT_POOL_PAGED, length, 0x64536553);
    if (!result)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;

    status = whisky_nt_RtlAbsoluteToSelfRelativeSD(&assigned, result, &length);
    if (!status && result->dacl)
        whisky_nt_security_map_acl((void *)((u8 *)result + result->dacl), mapping);
    if (!status && whisky_copy_to_kernel_nofault(output, &result, sizeof(result)))
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (status)
        whisky_nt_pool_free(result, 0, false, 0);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_SeAssignSecurity(
    const void *parent, const void *explicit, void **output, u8 directory,
    const struct whisky_nt_security_subject_context *subject,
    const u32 mapping[4], u32 pool_type)
{
    struct whisky_nt_security_subject_context captured_subject;
    u32 captured_mapping[4], captured_length;
    void *captured;
    u32 status;
    int error;

    if (parent || directory || pool_type != WHISKY_NT_POOL_PAGED)
        return WHISKY_NT_STATUS_NOT_SUPPORTED;
    if (!subject || !mapping || !output ||
        copy_from_kernel_nofault(&captured_subject, subject, sizeof(captured_subject)) ||
        copy_from_kernel_nofault(captured_mapping, mapping, sizeof(captured_mapping)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (!captured_subject.primary_token || captured_subject.client_token)
        return WHISKY_NT_STATUS_NOT_SUPPORTED;

    whisky_nt_xstate_suspend();
    if (whisky_nt_pool_current_irql() > 1) {
        status = WHISKY_NT_STATUS_INVALID_DEVICE_STATE;
        goto out;
    }
    error = whisky_nt_capture_security_descriptor_kernel(explicit, &captured,
                                                         &captured_length);
    if (error) {
        status = error == -ENOMEM ? WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES :
                 error == -EFAULT ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                                    WHISKY_NT_STATUS_INVALID_SECURITY_DESCR;
        goto out;
    }
    status = whisky_nt_assign_leaf_security(captured, captured_subject.primary_token,
                                            captured_mapping, output);
    kfree(captured);
out:
    whisky_nt_xstate_resume();
    return status;
}

static bool whisky_nt_security_owner_allowed(
    const struct whisky_nt_security_subject_context *subject, const u8 *owner,
    bool use_primary)
{
    struct whisky_nt_token *token = !use_primary && subject->client_token ?
        subject->client_token : subject->primary_token;
    u32 length = whisky_nt_RtlLengthSid((const void *)owner);
    bool allowed;

    if (!use_primary && subject->client_token && subject->impersonation_level < 2)
        return false;
    down_read(&token->security_lock);
    allowed = length == whisky_nt_RtlLengthSid(&token->user) &&
              !memcmp(owner, &token->user, length);
    for (unsigned int index = 0; !allowed && index < token->group_count; ++index)
        allowed = (token->group_attributes[index] & 8) &&
            length == whisky_nt_RtlLengthSid(&token->groups[index]) &&
            !memcmp(owner, &token->groups[index], length);
    allowed |= whisky_nt_token_privilege_enabled(token, 18, 0);
    up_read(&token->security_lock);
    return allowed;
}

static u32 whisky_nt_security_validate_sacl_update(
    const struct whisky_nt_security_subject_context *subject,
    const struct whisky_nt_acl_header *acl, u32 information)
{
    struct whisky_nt_token *token = subject->client_token ?
        subject->client_token : subject->primary_token;
    const u8 *cursor;
    u32 integrity = 0;
    bool relabel;

    if (subject->client_token && subject->impersonation_level < 2)
        return information & 0x10 ? 0xc0000446U : WHISKY_NT_STATUS_ACCESS_DENIED;
    down_read(&token->security_lock);
    for (unsigned int index = 0; index < token->group_count; ++index) {
        const struct whisky_nt_sid *sid = &token->groups[index];

        if ((token->group_attributes[index] & 0x20) &&
            !memcmp(sid->identifier_authority, (const u8[]){0,0,0,0,0,16}, 6) &&
            sid->subauthority_count)
            integrity = sid->subauthority[sid->subauthority_count - 1];
    }
    relabel = whisky_nt_token_privilege_enabled(token, 32, 0);
    up_read(&token->security_lock);
    if (!acl)
        return 0;
    cursor = (const u8 *)(acl + 1);
    for (u32 index = 0; index < acl->ace_count; ++index) {
        const struct whisky_nt_ace_header *ace = (const void *)cursor;
        const struct whisky_nt_sid *sid = (const void *)(ace + 1);

        if (ace->type == 17 && (information & 0x10)) {
            u32 level = sid->subauthority_count ?
                sid->subauthority[sid->subauthority_count - 1] : 0;
            u32 ceiling = ace->flags & 8 ? max(integrity, 0x2000U) : integrity;

            if ((ace->mask & ~7U) ||
                memcmp(sid->identifier_authority,
                       (const u8[]){0,0,0,0,0,16}, 6) ||
                (level > ceiling && !relabel))
                return 0xc0000446U; /* STATUS_INVALID_LABEL */
        }
        /* Whisky tokens currently have no process trust SID. Exact target
         * validation rejects trust-label changes in that token state. */
        if (ace->type == 20 && (information & 0x80))
            return WHISKY_NT_STATUS_ACCESS_DENIED;
        if (ace->type == 21 && (information & 0x100)) {
            if (ace->mask & 0xff000000U)
                return WHISKY_NT_STATUS_INVALID_PARAMETER;
            if (ace->flags & 0x40)
                return WHISKY_NT_STATUS_ACCESS_DENIED;
            if (memcmp(sid->identifier_authority,
                       (const u8[]){0,0,0,0,0,1}, 6) ||
                sid->subauthority_count != 1 || sid->subauthority[0])
                return WHISKY_NT_STATUS_INVALID_PARAMETER;
        }
        cursor += ace->size;
    }
    return 0;
}

static u32 whisky_nt_security_merge_descriptor(
    const struct whisky_nt_security_descriptor_relative *old,
    const struct whisky_nt_security_descriptor_relative *update,
    u32 information, const u32 mapping[4], void **result, u32 *result_length)
{
    static const u32 categories[] = {8, 0x10, 0x80, 0x100, 0x20, 0x40};
    struct whisky_nt_security_subject_context subject;
    const struct whisky_nt_security_descriptor_absolute *previous = (const void *)old;
    const struct whisky_nt_security_descriptor_absolute *change = (const void *)update;
    struct whisky_nt_security_descriptor_absolute merged = {.revision = 1};
    const struct whisky_security_acl *sources[6];
    const struct whisky_nt_acl_header *old_sacl, *new_sacl;
    struct whisky_nt_acl_header *sacl = NULL;
    struct whisky_nt_security_descriptor_relative *output = NULL;
    u32 status, sacl_size = 0, size;
    bool change_owner;

    *result = NULL;
    *result_length = 0;
    if (!old)
        return 0xc00000d7U; /* STATUS_NO_SECURITY_ON_OBJECT */
    old_sacl = old->control & 0x10 ? whisky_nt_sd_component(previous, WHISKY_SD_SACL) : NULL;
    new_sacl = update->control & 0x10 ? whisky_nt_sd_component(change, WHISKY_SD_SACL) : NULL;
    if (information & 0x10000) {
        information |= 0x7f;
        if (!old_sacl && !new_sacl) {
            information &= ~0x1f8U;
            if (update->control & 0x10)
                information |= 8;
            else
                merged.control |= update->control & 0x800;
        }
    }
    if (!whisky_nt_capture_subject(&subject))
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    change_owner = information & 1;
    merged.owner = (unsigned long)whisky_nt_sd_component(
        change_owner ? change : previous, WHISKY_SD_OWNER);
    merged.group = (unsigned long)whisky_nt_sd_component(
        information & 2 ? change : previous, WHISKY_SD_GROUP);
    status = 0xc000005aU; /* STATUS_INVALID_OWNER */
    if (!merged.owner || (change_owner && !whisky_nt_security_owner_allowed(
            &subject, (const void *)(unsigned long)merged.owner,
            update->control & 0x80)))
        goto out;
    status = 0xc000005bU; /* STATUS_INVALID_PRIMARY_GROUP */
    if (!merged.group)
        goto out;
    if (!change_owner)
        merged.control |= old->control & 1;
    if (!(information & 2))
        merged.control |= old->control & 2;
    if (information & 0x1f8) {
        status = whisky_nt_security_validate_sacl_update(&subject, new_sacl, information);
        if (status)
            goto out;
        if ((information & 0x100) && (status =
                whisky_nt_security_validate_sacl_update(&subject, old_sacl, 0x100)))
            goto out;
        for (u32 category = 0; category < ARRAY_SIZE(categories); ++category)
            sources[category] = (const void *)(information & categories[category] ?
                                                new_sacl : old_sacl);
        status = whisky_nt_sacl_merge(sources, NULL, 0, &sacl_size);
        if (status && status != WHISKY_NT_STATUS_BUFFER_TOO_SMALL)
            goto out;
        if (sacl_size) {
            sacl = kmalloc(sacl_size, GFP_KERNEL);
            status = WHISKY_NT_STATUS_NO_MEMORY;
            if (!sacl)
                goto out;
            status = whisky_nt_sacl_merge(sources, (void *)sacl, sacl_size, &sacl_size);
            if (status)
                goto out;
        }
        merged.sacl = (unsigned long)sacl;
        merged.control |= 0x10 | (update->control & 0x2000);
        if ((update->control & 0xa00) == 0xa00)
            merged.control |= 0x800;
    } else {
        merged.sacl = (unsigned long)old_sacl;
        merged.control |= old->control & 0x2830;
    }
    if (information & 4) {
        merged.dacl = update->control & 4 ?
            (unsigned long)whisky_nt_sd_component(change, WHISKY_SD_DACL) : 0;
        merged.control |= 4 | (update->control & 0x1000);
        if ((update->control & 0x500) == 0x500)
            merged.control |= 0x400;
    } else {
        merged.dacl = old->control & 4 ?
            (unsigned long)whisky_nt_sd_component(previous, WHISKY_SD_DACL) : 0;
        merged.control |= old->control & 0x140c;
    }
    if (update->control & 0x4000) {
        merged.control |= 0x4000;
        merged.sbz1 = update->sbz1;
    }
    size = whisky_nt_RtlLengthSecurityDescriptor(&merged) - sizeof(merged) + sizeof(*old);
    output = kzalloc(size, GFP_KERNEL);
    status = WHISKY_NT_STATUS_NO_MEMORY;
    if (!output)
        goto out;
    status = whisky_nt_RtlAbsoluteToSelfRelativeSD(&merged, output, &size);
    if (status)
        goto out;
    struct whisky_nt_acl_header *dacl = output->dacl ? (void *)((u8 *)output + output->dacl) : NULL;
    whisky_nt_security_map_acl((void *)dacl, mapping);
    whisky_nt_security_map_acl(output->sacl ? (void *)((u8 *)output + output->sacl) : NULL, mapping);
    if (change_owner && !(information & 4) && dacl) {
        static const u8 owner_rights[] = {1,1,0,0,0,0,0,3,4,0,0,0};
        u8 *cursor = (u8 *)(dacl + 1);

        for (u32 index = 0; index < dacl->ace_count; ++index) {
            struct whisky_nt_ace_header *ace = (void *)cursor;
            const u8 *sid;
            u32 sid_length;

            if (whisky_nt_ace_sid(cursor, ace->size, &sid, &sid_length) &&
                sid_length == sizeof(owner_rights) && !memcmp(sid, owner_rights, sid_length))
                ace->flags = (ace->flags & ~3U) | 8;
            cursor += ace->size;
        }
    }
    *result = output;
    *result_length = size;
    output = NULL;
out:
    kfree(output);
    kfree(sacl);
    whisky_nt_SeReleaseSubjectContext(&subject);
    return status;
}

/* IopCreateDefaultDeviceSecurityDescriptor at 0x5d9630 selects the device
 * type's DACL. SepInitializeDACLs at 0xa684d0 supplies these exact ACEs.
 * SeAssignSecurity supplies token owner/group and normalizes generic masks. */
static u32 whisky_nt_security_initial_device(
    u32 type, u32 characteristics, void **descriptor, u32 *length)
{
    const u16 *sddl;
    struct whisky_nt_security_subject_context subject;
    struct whisky_nt_security_descriptor_relative *initial = NULL;
    struct whisky_nt_security_descriptor_absolute absolute;
    u32 status, size;
    bool public_open = false;
    bool public_io = false;

    switch (type) {
    case 2:
        public_io = true;
        break;
    case 7:
        public_io = characteristics & 1;
        public_open = !public_io;
        break;
    case 3: case 8: case 9: case 0x12: case 0x14:
    case 0x20: case 0x24: case 0x2d: case 0x35:
        public_open = true;
        break;
    }
    sddl = public_io ?
        u"D:(A;;GX;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GX;;;RC)(A;;GRGWSD;;;IU)" :
        public_open ?
        u"D:(A;;GX;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GX;;;RC)S:(ML;;NW;;;LW)" :
        u"D:(A;;GRGWGX;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;RC)S:(ML;;NW;;;LW)";
    status = whisky_nt_sddl_convert(sddl, &initial, &size, false);
    if (status)
        return status;
    if (!whisky_nt_capture_subject(&subject)) {
        kfree(initial);
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    }
    absolute = (struct whisky_nt_security_descriptor_absolute){
        .revision = 1,
        .control = initial->control & ~WHISKY_NT_SECURITY_DESCRIPTOR_RELATIVE,
        .owner = (unsigned long)&subject.primary_token->user,
        .group = (unsigned long)&subject.primary_token->user,
        .sacl = initial->sacl ? (unsigned long)((u8 *)initial + initial->sacl) : 0,
        .dacl = initial->dacl ? (unsigned long)((u8 *)initial + initial->dacl) : 0,
    };
    size = whisky_nt_RtlLengthSecurityDescriptor(&absolute) - sizeof(absolute) +
           sizeof(*initial);
    *descriptor = kzalloc(size, GFP_KERNEL);
    status = WHISKY_NT_STATUS_NO_MEMORY;
    if (*descriptor) {
        status = whisky_nt_RtlAbsoluteToSelfRelativeSD(&absolute, *descriptor, &size);
        whisky_nt_security_map_acl((void *)((u8 *)*descriptor +
            ((struct whisky_nt_security_descriptor_relative *)*descriptor)->dacl),
            whisky_type_device.type_info.generic_mapping);
        *length = size;
    }
    whisky_nt_SeReleaseSubjectContext(&subject);
    kfree(initial);
    return status;
}

static u32 whisky_nt_security_replace_object(
    struct whisky_nt_object *object, u32 information, const void *descriptor)
{
    struct whisky_nt_type_descriptor *type = object->type_descriptor;
    void *captured = NULL, *replacement = NULL, *retired = NULL;
    struct whisky_nt_security_snapshot *retired_snapshot = NULL;
    u32 length = 0, replacement_length = 0, status;
    int result;

    result = whisky_nt_capture_security_descriptor_kernel(descriptor, &captured, &length);
    if (result || !captured)
        return result == -ENOMEM ? WHISKY_NT_STATUS_NO_MEMORY :
               result == -EFAULT || !descriptor ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
               WHISKY_NT_STATUS_INVALID_SECURITY_DESCR;
    down_write(&object->security_lock);
    status = whisky_nt_security_merge_descriptor(
        object->security_descriptor, captured, information,
        type->type_info.generic_mapping, &replacement, &replacement_length);
    if (!status) {
        retired = object->security_descriptor;
        retired_snapshot = object->security_snapshot;
        object->security_snapshot = NULL;
        object->security_descriptor = replacement;
        object->security_descriptor_length = replacement_length;
        if (object->type == WHISKY_NT_OBJECT_DEVICE) {
            struct whisky_nt_device_object_layout *device = object->native_body;
            struct whisky_nt_device_object_extension_layout *extension =
                device->device_object_extension;

            WRITE_ONCE(device->security_descriptor, replacement);
            WRITE_ONCE(extension->extension_flags,
                       READ_ONCE(extension->extension_flags) & ~0x800U);
        }
    }
    up_write(&object->security_lock);
    if (retired_snapshot)
        whisky_nt_security_snapshot_put(retired_snapshot);
    else
        kfree(retired);
    kfree(captured);
    return status;
}

extern u32 whisky_call_nt_security_method(void *target, const unsigned long *arguments);

static u32 whisky_nt_security_call_method(
    struct whisky_nt_object *object, u32 operation, u32 *information,
    void *descriptor, u32 *length)
{
    struct whisky_nt_type_descriptor *type = object->type_descriptor;
    struct whisky_nt_image *image = NULL;
    struct whisky_task_context *context;
    u8 mode = 0;
    unsigned int depth;
    u32 status;
    unsigned long arguments[9];

    rcu_read_lock();
    context = whisky_find_task_context_rcu(current);
    if (context && context->thread_object)
        mode = READ_ONCE(((struct whisky_nt_ethread_layout *)
                         context->thread_object->native_body)->tcb.previous_mode);
    rcu_read_unlock();
    if (!whisky_image_claim_callback(type->type_info.security_procedure, &image))
        return WHISKY_NT_STATUS_PROCEDURE_NOT_FOUND;
    arguments[0] = (unsigned long)object->native_body;
    arguments[1] = operation;
    arguments[2] = (unsigned long)information;
    arguments[3] = (unsigned long)descriptor;
    arguments[4] = (unsigned long)length;
    arguments[5] = (unsigned long)&object->security_descriptor;
    arguments[6] = type->type_info.pool_type;
    arguments[7] = (unsigned long)type->type_info.generic_mapping;
    arguments[8] = mode;
    depth = whisky_nt_callback_enter();
    status = whisky_call_nt_security_method(type->type_info.security_procedure, arguments);
    whisky_nt_callback_leave(depth);
    whisky_image_release_callback(image);
    return status;
}

static u32 whisky_nt_security_file_operation(
    struct whisky_nt_object *object, u32 information, void *descriptor,
    u32 length, u32 *required, bool set)
{
    struct whisky_nt_file_object_layout *file = object->native_body;
    struct whisky_nt_device_object_layout *device = whisky_nt_IoGetRelatedDeviceObject(file);
    void *irp;
    u8 *stack;
    u32 status;

    if (!device)
        return WHISKY_NT_STATUS_NO_SUCH_DEVICE;
    irp = whisky_nt_IoAllocateIrp(device->stack_size, 0);
    if (!irp)
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    stack = READ_ONCE(*(u8 **)((u8 *)irp + 0xb8)) - WHISKY_NT_IRP_STACK_SIZE;
    stack[0] = set ? 0x15 : 0x14;
    WRITE_ONCE(*(u32 *)(stack + 8), information);
    if (set)
        WRITE_ONCE(*(void **)(stack + 0x10), descriptor);
    else {
        WRITE_ONCE(*(u32 *)(stack + 0x0c), length);
        WRITE_ONCE(*(void **)((u8 *)irp + 0x18), descriptor);
    }
    WRITE_ONCE(*(void **)(stack + 0x30), file);
    WRITE_ONCE(*(void **)((u8 *)irp + 0xc0), file);
    WRITE_ONCE(*(u32 *)((u8 *)irp + 0x30), WHISKY_NT_STATUS_INVALID_DEVICE_REQUEST);
    status = whisky_nt_IoSynchronousCallDriver(device, irp);
    if (required)
        *required = READ_ONCE(*(u64 *)((u8 *)irp + 0x38));
    whisky_nt_IoFreeIrp(irp);
    return status;
}

static u32 whisky_nt_set_object_security(struct whisky_nt_object *object,
                                         u32 information, const void *descriptor)
{
    void *body = object->native_body;
    u32 status;

    if (!object->type_descriptor) {
        status = WHISKY_NT_STATUS_OBJECT_TYPE_MISMATCH;
    } else if (object->type_descriptor->type_info.security_procedure) {
        status = whisky_nt_security_call_method(object, 0, &information,
                                                (void *)descriptor, NULL);
    } else if (object->type == WHISKY_NT_OBJECT_FILE) {
        status = whisky_nt_security_file_operation(object, information,
                                                    (void *)descriptor, 0, NULL, true);
    } else if (object->type == WHISKY_NT_OBJECT_KEY) {
        struct {
            void *object;
            u32 *security_information;
            void *security_descriptor;
            void *call_context;
            void *object_context;
            void *reserved;
        } notification = {body, &information, (void *)descriptor};
        struct whisky_registry_operation *operation = NULL;
        bool perform;

        status = whisky_registry_operation_begin(38, &notification,
                    &notification.call_context, &operation, &perform);
        if (perform) {
            mutex_lock(&object->registry_values->lock);
            if (object->registry_values->deleted) {
                status = WHISKY_NT_STATUS_KEY_DELETED;
            } else {
                status = whisky_nt_security_replace_object(object,
                    *notification.security_information, notification.security_descriptor);
                if (!status)
                    object->registry_values->last_write_time_100ns =
                        whisky_registry_current_time_100ns();
            }
            mutex_unlock(&object->registry_values->lock);
        }
        status = whisky_registry_operation_finish(operation, 39, body,
                                                   &notification, status);
    } else {
        status = whisky_nt_security_replace_object(object, information, descriptor);
    }
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ObSetSecurityObjectByPointer(
    void *body, u32 information, const void *descriptor)
{
    struct whisky_nt_object *object;
    u32 status = WHISKY_NT_STATUS_INVALID_HANDLE;

    whisky_nt_xstate_suspend();
    object = whisky_reference_native_body_state(body, 0, true);
    if (object) {
        status = whisky_nt_set_object_security(object, information, descriptor);
        whisky_object_put(object);
    }
    whisky_nt_xstate_resume();
    return status;
}

/* NtSetSecurityObject, 19041.2965 RVA 0x5e30e0 and access mapping at 0x5e3418. */
static u32 WHISKY_NT_MS_ABI whisky_nt_ZwSetSecurityObject(
    unsigned long handle, u32 information, const void *descriptor)
{
    WHISKY_NT_SERVICE_MODE_SCOPE;
    struct whisky_nt_security_descriptor_relative *captured = NULL;
    struct whisky_task_context *context;
    struct whisky_nt_object *object;
    u32 length, status, access = 0;
    int error;

    if (!descriptor)
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if (information & 0x10000U) { /* BACKUP_SECURITY_INFORMATION */
        information |= 0x7fU;
        access = WHISKY_NT_ACCESS_SYSTEM_SECURITY | WHISKY_NT_WRITE_OWNER | 0x40000U;
    }
    if (information & 0x13U)
        access |= WHISKY_NT_WRITE_OWNER;
    if (information & 4U)
        access |= 0x40000U; /* WRITE_DAC */
    if ((information & 0x1e8U) ||
        ((information & 0x1f8U) && (information & 0x50000000U)))
        access |= WHISKY_NT_ACCESS_SYSTEM_SECURITY;

    whisky_nt_xstate_suspend();
    context = whisky_find_task_context_get(current);
    object = whisky_reference_handle_ex(context ? context->process : NULL,
                                         handle, 0, access, true,
                                         &status, NULL, NULL);
    if (!object)
        goto out;

    error = whisky_nt_capture_security_descriptor_kernel(descriptor,
                                                         (void **)&captured, &length);
    if (error) {
        status = error == -ENOMEM ? WHISKY_NT_STATUS_NO_MEMORY :
                 error == -EFAULT ? WHISKY_NT_STATUS_ACCESS_VIOLATION :
                                    WHISKY_NT_STATUS_INVALID_SECURITY_DESCR;
    } else {
        if ((information & 0x10000U) && !(captured->control & WHISKY_NT_SD_DACL_PRESENT))
            information &= ~0x1f8U;
        if (((information & 1U) && !captured->owner) ||
            ((information & 2U) && !captured->group))
            status = WHISKY_NT_STATUS_INVALID_SECURITY_DESCR;
        else
            status = whisky_nt_set_object_security(object, information, captured);
    }
    kfree(captured);
    whisky_object_put(object);
out:
    if (context)
        whisky_context_put(context);
    whisky_nt_xstate_resume();
    return status;
}

/* Build a selected-field query result. Query order differs from assignment
 * order: owner, group, DACL, SACL. A short caller buffer is left untouched. */
static u32 whisky_nt_security_query_descriptor(
    const struct whisky_nt_security_descriptor_relative *descriptor,
    u32 information, void *buffer, u32 *length)
{
    const struct whisky_nt_security_descriptor_absolute *source = (const void *)descriptor;
    const void *parts[4] = {};
    u32 sizes[4] = {}, offsets[4] = {};
    struct whisky_nt_acl_header *filtered = NULL;
    struct whisky_nt_security_descriptor_relative header = {.revision = 1, .control = 0x8000};
    u32 size = sizeof(header), capacity = *length;

    if (information & 0x10000)
        information |= 0x7f;
    if (descriptor) {
        for (u32 component = 0; component < 4; ++component) {
            u32 flag = component < 2 ? 1U << component : component == 2 ? 4 : 0x1f8;
            u32 source_index = component < 2 ? component : component == 2 ? WHISKY_SD_DACL : WHISKY_SD_SACL;

            if (!(information & flag))
                continue;
            header.control |= descriptor->control & (component == 0 ? 1 :
                component == 1 ? 2 : component == 2 ? 0x140c : 0x2830);
            if (component >= 2 && !(descriptor->control & (component == 2 ? 4 : 0x10)))
                continue;
            parts[component] = whisky_nt_sd_component(source, source_index);
            sizes[component] = whisky_nt_sd_component_length(parts[component], source_index);
        }
        if (parts[3]) {
            const struct whisky_nt_acl_header *acl = parts[3];
            const u8 *cursor = (const u8 *)(acl + 1);
            u32 selected_size = sizeof(*acl), count = 0;

            filtered = kzalloc(acl->size, GFP_KERNEL);
            if (!filtered)
                return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            filtered->revision = acl->revision;
            for (u32 index = 0; index < acl->ace_count; ++index) {
                const struct whisky_nt_ace_header *ace = (const void *)cursor;

                if (information & whisky_nt_sacl_ace_information(ace->type)) {
                    memcpy((u8 *)filtered + selected_size, ace, ace->size);
                    selected_size += ace->size;
                    ++count;
                }
                cursor += ace->size;
            }
            filtered->size = selected_size;
            filtered->ace_count = count;
            parts[3] = filtered;
            sizes[3] = selected_size;
        }
    }
    for (u32 component = 0; component < 4; ++component)
        if (sizes[component]) {
            offsets[component] = size;
            size += sizes[component];
        }
    *length = size;
    if (capacity < size) {
        kfree(filtered);
        return WHISKY_NT_STATUS_BUFFER_TOO_SMALL;
    }
    header.owner = offsets[0];
    header.group = offsets[1];
    header.dacl = offsets[2];
    header.sacl = offsets[3];
    memcpy(buffer, &header, sizeof(header));
    for (u32 component = 0; component < 4; ++component)
        if (sizes[component])
            memcpy((u8 *)buffer + offsets[component], parts[component], sizes[component]);
    kfree(filtered);
    return WHISKY_NT_STATUS_SUCCESS;
}

static u32 whisky_nt_security_reference_snapshot(
    struct whisky_nt_object *object, void **descriptor)
{
    struct whisky_nt_security_snapshot *snapshot;
    void *retired = NULL;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    *descriptor = NULL;
    down_write(&object->security_lock);
    if (!object->security_descriptor)
        goto out;
    snapshot = object->security_snapshot;
    if (!snapshot) {
        snapshot = kmalloc(struct_size(snapshot, descriptor,
                           object->security_descriptor_length), GFP_KERNEL);
        if (!snapshot) {
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        refcount_set(&snapshot->references, 1); /* object ownership */
        snapshot->length = object->security_descriptor_length;
        memcpy(snapshot->descriptor, object->security_descriptor, snapshot->length);
        retired = object->security_descriptor;
        object->security_descriptor = snapshot->descriptor;
        object->security_snapshot = snapshot;
        if (object->type == WHISKY_NT_OBJECT_DEVICE)
            WRITE_ONCE(((struct whisky_nt_device_object_layout *)object->native_body)
                           ->security_descriptor, snapshot->descriptor);
    }
    refcount_inc(&snapshot->references);
    *descriptor = snapshot->descriptor;
out:
    up_write(&object->security_lock);
    kfree(retired);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_ObGetObjectSecurity(
    void *body, void **descriptor, u8 *allocated)
{
    struct whisky_nt_object *object;
    void *snapshot = NULL;
    u8 copied = 0;
    u32 status;

    whisky_nt_xstate_suspend();
    object = whisky_reference_native_body_state(body, 0, true);
    status = WHISKY_NT_STATUS_INVALID_HANDLE;
    if (!object)
        goto out;
    if (object->type == WHISKY_NT_OBJECT_DEVICE ||
        object->type == WHISKY_NT_OBJECT_KEY ||
        object->type == WHISKY_NT_OBJECT_FILE ||
        (object->type_descriptor && object->type_descriptor->type_info.security_procedure)) {
        u32 length = 0x100, information = 0x1bf;

        copied = 1;
        snapshot = whisky_nt_pool_allocate(1, length, 0x7153624f);
        status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        while (snapshot) {
            if (object->type_descriptor && object->type_descriptor->type_info.security_procedure)
                status = whisky_nt_security_call_method(object, 1, &information, snapshot, &length);
            else if (object->type == WHISKY_NT_OBJECT_FILE)
                status = whisky_nt_security_file_operation(object, information, snapshot,
                                                            length, &length, false);
            else {
                down_read(&object->security_lock);
                status = whisky_nt_security_query_descriptor(object->security_descriptor,
                                                              information, snapshot, &length);
                up_read(&object->security_lock);
            }
            if (status != WHISKY_NT_STATUS_BUFFER_TOO_SMALL)
                break;
            whisky_nt_pool_free(snapshot, 0, false, 0);
            snapshot = whisky_nt_pool_allocate(1, length, 0x7153624f);
            status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
        }
        if ((s32)status < 0 && snapshot) {
            whisky_nt_pool_free(snapshot, 0, false, 0);
            snapshot = NULL;
        }
    } else {
        status = whisky_nt_security_reference_snapshot(object, &snapshot);
    }
    if (!status &&
        (whisky_copy_to_kernel_nofault(allocated, &copied, sizeof(copied)) ||
         whisky_copy_to_kernel_nofault(descriptor, &snapshot, sizeof(snapshot)))) {
        /* Do not leave an allocation flag behind when the pointer output
         * faults after it. More importantly, publish the pointer only after
         * the caller has accepted the ownership indicator. */
        const u8 no_allocation = 0;

        whisky_copy_to_kernel_nofault(allocated, &no_allocation,
                                       sizeof(no_allocation));
        if (snapshot) {
            if (copied)
                whisky_nt_pool_free(snapshot, 0, false, 0);
            else
                whisky_nt_security_snapshot_put(container_of(snapshot,
                    struct whisky_nt_security_snapshot, descriptor));
        }
        status = WHISKY_NT_STATUS_ACCESS_VIOLATION;
    }
    whisky_object_put(object);
out:
    whisky_nt_xstate_resume();
    return status;
}

static void WHISKY_NT_MS_ABI whisky_nt_ObReleaseObjectSecurity(
    void *descriptor, u8 allocated)
{
    if (!descriptor)
        return;
    whisky_nt_xstate_suspend();
    if (allocated)
        whisky_nt_pool_free(descriptor, 0, false, 0);
    else
        whisky_nt_security_snapshot_put(container_of(descriptor,
            struct whisky_nt_security_snapshot, descriptor));
    whisky_nt_xstate_resume();
}
