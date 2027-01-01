/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_STORAGE_BACKEND_H
#define WHISKY_NT_STORAGE_BACKEND_H
#include "whisky_nt_storage.h"
#include "whisky_nt_storage_ownership.h"

static DEFINE_SPINLOCK(whisky_storage_guard);
static unsigned long whisky_storage_lock(void)
{
    unsigned long flags;

    spin_lock_irqsave(&whisky_storage_guard, flags);
    return flags;
}

static void whisky_storage_unlock(unsigned long flags)
{
    spin_unlock_irqrestore(&whisky_storage_guard, flags);
}

static void *whisky_storage_alloc(size_t bytes)
{
    return kzalloc(bytes, GFP_KERNEL_ACCOUNT);
}

#define whisky_storage_free kfree
#define whisky_storage_put whisky_object_put
#define whisky_storage_copy copy_from_kernel_nofault

static void whisky_storage_set_process_slot(struct whisky_nt_object *process,
                                             struct whisky_account_node *node)
{
    struct whisky_nt_eprocess_layout *body = process->native_body;

    static_assert(offsetof(struct whisky_nt_eprocess_layout, disk_io_attribution) == 0x958);
    WRITE_ONCE(body->disk_io_attribution, node);
}

#include "whisky_nt_storage_manager.h"
#undef whisky_storage_free
#undef whisky_storage_put
#undef whisky_storage_copy

int whisky_nt_disk_account_start(void *body, u64 parent, u64 *id)
{
    struct whisky_nt_process *process, *owner = NULL;
    struct whisky_nt_object *object;
    unsigned long flags;
    unsigned int bucket;
    int result;

    /* A process reference excludes the last whisky_process_put until
     * membership and the EPROCESS field have been published together. */
    spin_lock_irqsave(&whisky_nt_process_lock, flags);
    hash_for_each(whisky_nt_processes, bucket, process, node) {
        if (process->linked && process->native_object->native_body == body &&
            refcount_inc_not_zero(&process->refs)) {
            owner = process;
            break;
        }
    }
    spin_unlock_irqrestore(&whisky_nt_process_lock, flags);
    if (!owner)
        return -ESRCH;
    object = whisky_object_get(owner->native_object);
    result = whisky_account_attach(object, parent, id);
    if (result)
        whisky_object_put(object);
    whisky_process_put(owner);
    return result;
}
EXPORT_SYMBOL_GPL(whisky_nt_disk_account_start);

int whisky_nt_disk_account_stop(u64 id)
{
    return whisky_account_detach(NULL, id);
}
EXPORT_SYMBOL_GPL(whisky_nt_disk_account_stop);

int whisky_nt_disk_account_query(u64 id, struct whisky_nt_disk_usage *reads,
                                struct whisky_nt_disk_usage *writes)
{
    struct whisky_disk_totals r, w;
    int status;

    static_assert(sizeof(r) == sizeof(*reads));
    if (!reads || !writes)
        return -EINVAL;
    status = whisky_account_snapshot(id, &r, &w);
    if (!status) {
        memcpy(reads, &r, sizeof(r));
        memcpy(writes, &w, sizeof(w));
    }
    return status;
}
EXPORT_SYMBOL_GPL(whisky_nt_disk_account_query);

int whisky_nt_paging_file_register(void *body, u64 *id)
{
    struct whisky_nt_object *file = whisky_reference_native_body(body, WHISKY_NT_OBJECT_FILE);
    int result;

    if (!file)
        return -EBADF;
    /* Serialize against the transition to zero handles. The registration
     * owns a body reference, not an extra handle that could suppress CLEANUP. */
    mutex_lock(&whisky_nt_namespace_lock);
    result = atomic_read(&file->handles) > 0 ? whisky_storage_page_attach(file, id) : -EBADF;
    mutex_unlock(&whisky_nt_namespace_lock);
    if (result)
        whisky_object_put(file);
    return result;
}
EXPORT_SYMBOL_GPL(whisky_nt_paging_file_register);

int whisky_nt_paging_file_unregister(u64 id)
{
    return whisky_storage_page_detach(id);
}
EXPORT_SYMBOL_GPL(whisky_nt_paging_file_unregister);

/* The default IopDiskIoAttributionBaseIoSize in the target image is
 * 8192. No runtime base-size override is currently wired to this manager. */
static const u32 whisky_disk_base_size = 8192;

static u32 WHISKY_NT_MS_ABI whisky_nt_IoRecordIoAttribution(
    u64 handle, const struct whisky_disk_record *record)
{
    return whisky_storage_record(handle, record, whisky_disk_base_size);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_FsRtlIsSystemPagingFile(const void *file)
{
    return whisky_storage_page_contains(file);
}

/* The IRP contains a key, not a pointer or an independent reference.
 * IoRecordIoAttribution must revalidate that key for each record. */
static u32 WHISKY_NT_MS_ABI whisky_nt_IoSetIoAttributionIrp(
    void *irp, void *source, u32 flags)
{
    struct whisky_nt_irp_extension_layout *extension;
    struct whisky_nt_irp_meta *meta;
    struct whisky_nt_object *owner;
    void *body;
    u64 id;
    u32 status = WHISKY_NT_STATUS_SUCCESS;

    if (flags != 1 && flags != 2)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    owner = whisky_reference_native_body(source, flags == 1 ?
        WHISKY_NT_OBJECT_THREAD : WHISKY_NT_OBJECT_PROCESS);
    if (!owner)
        return WHISKY_NT_STATUS_NOT_FOUND;
    body = owner->native_body;
    if (flags == 1) {
        struct whisky_nt_ethread_layout *thread = body;
        void *on_behalf = READ_ONCE(thread->work_on_behalf_thread);

        if (on_behalf) {
            struct whisky_nt_object *delegate = whisky_reference_native_body(
                on_behalf, WHISKY_NT_OBJECT_THREAD);

            if (!delegate) {
                whisky_object_put(owner);
                return WHISKY_NT_STATUS_NOT_FOUND;
            }
            whisky_object_put(owner);
            owner = delegate;
            thread = owner->native_body;
        }
        if (!on_behalf && thread == whisky_nt_KeGetCurrentThread() &&
            READ_ONCE(thread->tcb.apc_state.process) != READ_ONCE(thread->tcb.process)) {
            id = whisky_storage_process_id(READ_ONCE(thread->tcb.apc_state.process));
            if (id)
                goto release_source;
        }
        body = READ_ONCE(thread->tcb.process);
    }
    id = whisky_storage_process_id(body);
release_source:
    whisky_object_put(owner);
    if (!id)
        return WHISKY_NT_STATUS_NOT_FOUND;
    meta = whisky_irp_meta_get_or_create(irp, &status);
    if (!meta)
        return status;
    extension = whisky_irp_get_extension(irp, 6, meta, &status);
    if (extension && whisky_copy_to_kernel_nofault(
            &extension->disk_io_attribution_handle, &id, sizeof(id))) {
        whisky_irp_meta_put(meta);
        whisky_nt_raise_access_violation(&extension->disk_io_attribution_handle, true);
    }
    whisky_irp_meta_put(meta);
    return status;
}
#endif
