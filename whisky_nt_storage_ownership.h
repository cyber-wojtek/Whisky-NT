// SPDX-License-Identifier: GPL-2.0
#ifndef WHISKY_NT_STORAGE_OWNERSHIP_H
#define WHISKY_NT_STORAGE_OWNERSHIP_H

/*
 * Internal state transitions. The owning manager serializes publication,
 * lookup and removal. The object reference is acquired before publication
 * and returned to the manager for release outside its lock.
 */
struct whisky_paging_binding {
    struct whisky_paging_binding *next;
    const void *file;
    struct whisky_nt_object *reference;
    u64 registration;
};

static inline bool whisky_paging_contains_locked(struct whisky_paging_binding *head,
                                                 const void *file)
{
    for (; head; head = head->next)
        if (head->file == file)
            return true;
    return false;
}

static inline bool whisky_paging_publish_locked(struct whisky_paging_binding **head,
    struct whisky_paging_binding *binding, struct whisky_nt_object *reference)
{
    if (!head || !binding || !reference || reference->type != WHISKY_NT_OBJECT_FILE ||
        !reference->native_body || binding->reference ||
        whisky_paging_contains_locked(*head, reference->native_body))
        return false;
    binding->reference = reference;
    binding->file = reference->native_body;
    binding->next = *head;
    *head = binding;
    return true;
}

static inline struct whisky_nt_object *whisky_paging_remove_locked(
    struct whisky_paging_binding **head, struct whisky_paging_binding *binding)
{
    struct whisky_nt_object *reference;

    if (!head || !binding)
        return NULL;
    while (*head && *head != binding)
        head = &(*head)->next;
    if (!*head)
        return NULL;
    *head = binding->next;
    reference = binding->reference;
    binding->next = NULL;
    binding->file = NULL;
    binding->reference = NULL;
    binding->registration = 0;
    return reference;
}

/* IoRecordIoAttribution reads the version before looking up the ID.
 * Both timestamp fields are in unbiased interrupt time units. */
struct whisky_disk_record {
    u32 version, flags, bytes, reserved;
    u64 start, finish;
};
struct whisky_disk_totals {
    u64 outstanding, queue_time, service_time, bytes, units;
};
struct whisky_disk_account {
    u64 last_finish, last_start, busy_since, outstanding;
    struct whisky_disk_totals reads, writes;
};
static_assert(sizeof(struct whisky_disk_record) == 32, "attribution input");
static_assert(sizeof(struct whisky_disk_totals) == 40, "attribution counters");
static_assert(offsetof(struct whisky_disk_account, writes) == 0x48, "write counters");

/* The manager lock protects counters. The caller retains the
 * leaf, and each child retains its parent while that child is live. */
static inline u32 whisky_disk_account_locked(struct whisky_disk_account *account,
    const struct whisky_disk_record *record, u32 base_size)
{
    struct whisky_disk_totals *totals;
    u64 stamp = record->finish, service = 0, boundary;
    u32 operation = record->flags & 255;

    if (!base_size)
        return 0xc000000dU;
    if (operation == 3)
        totals = &account->reads;
    else if (operation == 4)
        totals = &account->writes;
    else
        return 0xc00000bbU;
    if (record->flags & 0x100) {
        if (!account->outstanding || stamp < account->busy_since)
            account->busy_since = stamp;
        ++account->outstanding;
        ++totals->outstanding;
        return 0;
    }
    --account->outstanding;
    --totals->outstanding;
    if (!(record->flags & 0x200)) {
        boundary = account->last_finish > record->start ? account->last_finish : record->start;
        if (stamp >= boundary) {
            service = stamp - boundary;
            account->last_finish = stamp;
        }
        stamp = record->start;
    }
    boundary = account->last_start > account->busy_since ? account->last_start :
                                                            account->busy_since;
    if (stamp >= boundary) {
        totals->queue_time += stamp - boundary;
        account->last_start = stamp;
    }
    if (!(record->flags & 0x200)) {
        totals->service_time += service;
        totals->bytes += record->bytes;
        totals->units += (u32)(record->bytes - 1U + base_size) / base_size;
    }
    return 0;
}

/* A table entry owns a reference until unlink. Each child holds a
 * reference to its immutable parent. Lookup pins the leaf under the
 * manager lock. Counter updates reacquire it after capturing the record. */
struct whisky_account_node {
    /* Keep the native key and counter offsets visible to the Executive.
     * Tree links are private to the host. Do not publish a host list as
     * a Windows RTL_BALANCED_NODE. */
    u64 reserved_tree[3];
    u64 id, references;
    u64 reserved_lock;
    struct whisky_disk_account counters;
    u64 reserved_owner, reserved_rundown;
    struct whisky_account_node *parent;
    struct whisky_account_node *next;
    struct whisky_nt_object *process;
    bool published;
};
static_assert(offsetof(struct whisky_account_node, id) == 0x18, "attribution key");
static_assert(offsetof(struct whisky_account_node, references) == 0x20, "attribution references");
static_assert(offsetof(struct whisky_account_node, counters) == 0x30, "attribution counters");
static_assert(offsetof(struct whisky_account_node, parent) == 0xb0, "attribution parent");

struct whisky_account_table {
    struct whisky_account_node *head;
    u64 sequence;
};

static inline struct whisky_account_node *whisky_find_account_locked(
    struct whisky_account_table *table, u64 id)
{
    struct whisky_account_node *node;

    for (node = table->head; node; node = node->next)
        if (node->id == id)
            return node;
    return NULL;
}

/* Storage is supplied zeroed by the owner, which frees only nodes
 * returned on the retired list after releasing its lock. */
static inline bool whisky_publish_account_locked(struct whisky_account_table *table,
    struct whisky_account_node *node, struct whisky_account_node *parent)
{
    if (!node || node->references || node->id || (parent &&
        (parent->references == ~(u64)0 || whisky_find_account_locked(table, parent->id) != parent)))
        return false;
    do {
        ++table->sequence;
    } while (!table->sequence || whisky_find_account_locked(table, table->sequence));
    if (parent)
        ++parent->references;
    node->parent = parent;
    node->id = table->sequence;
    node->references = 1;
    node->published = true;
    node->next = table->head;
    table->head = node;
    return true;
}

static inline struct whisky_account_node *whisky_pin_account_locked(
    struct whisky_account_table *table, u64 id)
{
    struct whisky_account_node *node = whisky_find_account_locked(table, id);

    if (!node || node->references == ~(u64)0)
        return NULL;
    ++node->references;
    return node;
}

static inline void whisky_put_account_locked(struct whisky_account_node *node,
                                             struct whisky_account_node **retired)
{
    while (node && node->references > (u64)node->published && !--node->references) {
        struct whisky_account_node *parent = node->parent;

        node->parent = NULL;
        node->next = *retired;
        *retired = node;
        node = parent;
    }
}

static inline bool whisky_unpublish_account_locked(struct whisky_account_table *table,
    struct whisky_account_node *node, struct whisky_account_node **retired)
{
    struct whisky_account_node **link = &table->head;

    while (*link && *link != node)
        link = &(*link)->next;
    if (!node || !*link)
        return false;
    *link = node->next;
    node->next = NULL;
    node->published = false;
    whisky_put_account_locked(node, retired);
    return true;
}

static inline u32 whisky_record_pinned_locked(struct whisky_account_node *node,
    const struct whisky_disk_record *record, u32 base_size)
{
    u32 status;

    if (record->version != 1)
        return 0xc0000059U;
    if (!node)
        return 0xc0000008U;
    if (!base_size)
        return 0xc000000dU;
    for (; node; node = node->parent) {
        /* RVA 462dfe skips the final ancestor for bit 11 unless bit 9 is set. */
        if ((record->flags & 0xa00) == 0x800 && !node->parent)
            continue;
        status = whisky_disk_account_locked(&node->counters, record, base_size);
        if (status)
            return status;
    }
    return 0;
}
static inline u32 whisky_record_account_locked(struct whisky_account_table *table,
    u64 id, const struct whisky_disk_record *record, u32 base_size)
{
    return whisky_record_pinned_locked(whisky_find_account_locked(table, id),
                                        record, base_size);
}
#endif
