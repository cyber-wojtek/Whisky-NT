/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_STORAGE_MANAGER_H
#define WHISKY_NT_STORAGE_MANAGER_H

#include "whisky_nt_storage_ownership.h"

/* Shared by the production adapter and the host concurrency tests.
 * storage_lock serializes membership and counts. No allocation, release
 * of a native object or callback is allowed inside this lock. */
static struct whisky_account_table whisky_disk_accounts;
static struct whisky_paging_binding *whisky_paging_files;
static u64 whisky_next_paging_id;
static bool whisky_storage_closed;

static void whisky_storage_release_nodes(struct whisky_account_node *retired)
{
    while (retired) {
        struct whisky_account_node *next = retired->next;

        whisky_storage_free(retired);
        retired = next;
    }
}

static struct whisky_account_node *whisky_account_for_process_locked(void *body)
{
    struct whisky_account_node *node;

    for (node = whisky_disk_accounts.head; node; node = node->next)
        if (node->process && node->process->native_body == body)
            return node;
    return NULL;
}

/* Takes ownership of one process reference on success. The caller checks
 * process membership and excludes final unlink through publication. */
static int whisky_account_attach(struct whisky_nt_object *process, u64 parent_id, u64 *out)
{
    struct whisky_account_node *node, *parent;
    unsigned long flags;
    int error = 0;

    if (!out || !process || process->type != WHISKY_NT_OBJECT_PROCESS ||
        !process->native_body)
        return -EINVAL;
    node = whisky_storage_alloc(sizeof(*node));
    if (!node)
        return -ENOMEM;
    flags = whisky_storage_lock();
    parent = whisky_find_account_locked(&whisky_disk_accounts, parent_id);
    if (whisky_storage_closed)
        error = -ESHUTDOWN;
    else if (whisky_account_for_process_locked(process->native_body))
        error = -EEXIST;
    else if (parent_id && !parent)
        error = -ENOENT;
    else if (!whisky_publish_account_locked(&whisky_disk_accounts, node, parent))
        error = -EOVERFLOW;
    else {
        node->process = process;
        whisky_storage_set_process_slot(process, node);
        *out = node->id;
    }
    whisky_storage_unlock(flags);
    if (error)
        whisky_storage_free(node);
    return error;
}

static int whisky_account_detach(void *process_body, u64 id)
{
    struct whisky_account_node *node, *retired = NULL;
    struct whisky_nt_object *object = NULL;
    unsigned long flags = whisky_storage_lock();

    node = process_body ? whisky_account_for_process_locked(process_body) :
                         whisky_find_account_locked(&whisky_disk_accounts, id);
    if (node) {
        object = node->process;
        whisky_storage_set_process_slot(object, NULL);
        node->process = NULL;
        whisky_unpublish_account_locked(&whisky_disk_accounts, node, &retired);
    }
    whisky_storage_unlock(flags);
    if (!object)
        return -ENOENT;
    whisky_storage_release_nodes(retired);
    whisky_storage_put(object);
    return 0;
}

static u64 whisky_storage_process_id(void *body)
{
    struct whisky_account_node *node;
    unsigned long flags = whisky_storage_lock();
    u64 id;

    node = whisky_account_for_process_locked(body);
    id = node ? node->id : 0;
    whisky_storage_unlock(flags);
    return id;
}

static int whisky_account_snapshot(u64 id, struct whisky_disk_totals *reads,
                                   struct whisky_disk_totals *writes)
{
    struct whisky_account_node *node;
    unsigned long flags;
    int result = -ENOENT;

    if (!reads || !writes)
        return -EINVAL;
    flags = whisky_storage_lock();
    node = whisky_find_account_locked(&whisky_disk_accounts, id);
    if (node) {
        *reads = node->counters.reads;
        *writes = node->counters.writes;
        result = 0;
    }
    whisky_storage_unlock(flags);
    return result;
}

/* Accept a record only after a version check and a referenced ID lookup.
 * Withdrawing a key blocks new admissions but a pinned update can finish
 * on the original parent chain, even if its process has exited. */
static u32 whisky_storage_record(u64 id, const struct whisky_disk_record *input, u32 unit)
{
    struct whisky_account_node *node, *retired = NULL;
    struct whisky_disk_record record;
    unsigned long flags;
    u32 status;

    if (!input || whisky_storage_copy(&record.version, input, sizeof(record.version)))
        return 0xc0000005U;
    if (record.version != 1)
        return 0xc0000059U;
    flags = whisky_storage_lock();
    node = whisky_pin_account_locked(&whisky_disk_accounts, id);
    whisky_storage_unlock(flags);
    if (!node)
        return 0xc0000008U;
    status = whisky_storage_copy((unsigned char *)&record + sizeof(record.version),
                                 (const unsigned char *)input + sizeof(record.version),
                                 sizeof(record) - sizeof(record.version)) ?
             0xc0000005U : 0;
    flags = whisky_storage_lock();
    if (!status)
        status = whisky_record_pinned_locked(node, &record, unit);
    whisky_put_account_locked(node, &retired);
    whisky_storage_unlock(flags);
    whisky_storage_release_nodes(retired);
    return status;
}

static struct whisky_paging_binding *whisky_storage_page_by_id_locked(u64 id)
{
    struct whisky_paging_binding *p;

    for (p = whisky_paging_files; p; p = p->next)
        if (p->registration == id)
            return p;
    return NULL;
}

/* Registration consumes the reference on success only. Opaque IDs make
 * an old removal request harmless after the same file is registered again. */
static int whisky_storage_page_attach(struct whisky_nt_object *object, u64 *id)
{
    struct whisky_paging_binding *binding;
    unsigned long flags;
    int error = 0;

    if (!id || !object || object->type != WHISKY_NT_OBJECT_FILE ||
        !object->native_body || !object->file_create_succeeded ||
        object->file_cleanup_complete)
        return -EINVAL;
    binding = whisky_storage_alloc(sizeof(*binding));
    if (!binding)
        return -ENOMEM;
    flags = whisky_storage_lock();
    if (whisky_storage_closed)
        error = -ESHUTDOWN;
    else if (!whisky_paging_publish_locked(&whisky_paging_files, binding, object))
        error = -EEXIST;
    else {
        do {
            ++whisky_next_paging_id;
        } while (!whisky_next_paging_id ||
                 whisky_storage_page_by_id_locked(whisky_next_paging_id));
        binding->registration = whisky_next_paging_id;
        *id = binding->registration;
    }
    whisky_storage_unlock(flags);
    if (error)
        whisky_storage_free(binding);
    return error;
}

static bool whisky_storage_page_contains(const void *file)
{
    unsigned long flags = whisky_storage_lock();
    bool present = whisky_paging_contains_locked(whisky_paging_files, file);

    whisky_storage_unlock(flags);
    return present;
}

static int whisky_storage_page_detach(u64 id)
{
    struct whisky_paging_binding *binding;
    struct whisky_nt_object *object;
    unsigned long flags = whisky_storage_lock();

    binding = whisky_storage_page_by_id_locked(id);
    object = whisky_paging_remove_locked(&whisky_paging_files, binding);
    whisky_storage_unlock(flags);
    if (!object)
        return -ENOENT;
    whisky_storage_free(binding);
    whisky_storage_put(object);
    return 0;
}

static void whisky_storage_rundown(void)
{
    unsigned long flags = whisky_storage_lock();

    whisky_storage_closed = true;
    while (whisky_paging_files) {
        u64 id = whisky_paging_files->registration;

        whisky_storage_unlock(flags);
        whisky_storage_page_detach(id);
        flags = whisky_storage_lock();
    }
    while (whisky_disk_accounts.head) {
        u64 id = whisky_disk_accounts.head->id;

        whisky_storage_unlock(flags);
        whisky_account_detach(NULL, id);
        flags = whisky_storage_lock();
    }
    whisky_storage_unlock(flags);
}
#endif
