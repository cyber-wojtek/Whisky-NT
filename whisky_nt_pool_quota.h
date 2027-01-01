/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_POOL_QUOTA_H
#define WHISKY_NT_POOL_QUOTA_H

#include "whisky_nt_quota_contract.h"

/* Exact default-block initialization +a6f1bc and inheritance +6da1b0.
 * Private blocks and MM-backed quota growth are not published yet. */
static_assert(offsetof(struct whisky_nt_eprocess_layout, quota_block) == 0x568);
static_assert(offsetof(struct whisky_nt_eprocess_layout, process_quota_usage) == 0x470);
static_assert(offsetof(struct whisky_nt_eprocess_layout, process_quota_peak) == 0x480);

static DEFINE_SPINLOCK(whisky_nt_pool_quota_lock);
static struct whisky_nt_pool_quota_block whisky_nt_default_pool_quota = {
    .entries = {
        { .limit = U64_MAX }, { .limit = U64_MAX },
        { .limit = U64_MAX }, { .limit = U64_MAX },
    },
};

/* PspChargeQuota +27c5c0 checks the block total before publishing usage or
 * peaks. Pool types zero and one also maintain the EPROCESS counters. The
 * default block's unlimited limit does not bypass overflow detection. */
static bool whisky_nt_pool_quota_charge_locked(
    struct whisky_nt_eprocess_layout *process, bool system,
    unsigned int type, u64 bytes)
{
    struct whisky_nt_pool_quota_block *block = process->quota_block;

    lockdep_assert_held(&whisky_nt_pool_quota_lock);
    if (system)
        return true;
    if (WARN_ON_ONCE(!block || type >= ARRAY_SIZE(block->entries)))
        return false;
    return whisky_nt_quota_try_charge(block, process->process_quota_usage,
        process->process_quota_peak, type, bytes);
}

static void whisky_nt_pool_quota_return_locked(
    struct whisky_nt_eprocess_layout *process, bool system,
    unsigned int type, u64 bytes)
{
    struct whisky_nt_pool_quota_block *block = process->quota_block;
    u64 remaining;

    lockdep_assert_held(&whisky_nt_pool_quota_lock);
    if (system || !bytes)
        return;
    if (WARN_ON_ONCE(!block || type >= ARRAY_SIZE(block->entries)))
        return;
    remaining = whisky_nt_quota_return_amount(block, &whisky_nt_default_pool_quota,
                                              process->process_quota_usage, type, bytes);
    if (remaining)
        whisky_nt_KeBugCheckEx(0x21, (unsigned long)process, type,
                              bytes, remaining);
}

/* The target wrappers +30c1b0/+30e780 select paged only for PoolType == 1.
 * An independently retained EPROCESS remains chargeable after its process
 * wrapper retires, so reference the native body including delete-pending
 * objects. System exemption uses immutable identity metadata, not flags3. */
static u32 whisky_nt_pool_quota_change(void *body, unsigned int type,
                                      u64 bytes, bool release)
{
    struct whisky_nt_object *object = whisky_reference_native_body_state(
        body, WHISKY_NT_OBJECT_PROCESS, true);
    unsigned long flags;
    bool ok = true;

    if (!object)
        whisky_nt_raise_access_violation((void *)((unsigned long)body +
            offsetof(struct whisky_nt_eprocess_layout, quota_block)), false);
    spin_lock_irqsave(&whisky_nt_pool_quota_lock, flags);
    if (release)
        whisky_nt_pool_quota_return_locked(object->native_body,
            object->process_quota_system, type, bytes);
    else
        ok = whisky_nt_pool_quota_charge_locked(object->native_body,
            object->process_quota_system, type, bytes);
    spin_unlock_irqrestore(&whisky_nt_pool_quota_lock, flags);
    whisky_object_put(object);
    return ok ? WHISKY_NT_STATUS_SUCCESS : whisky_nt_quota_denial_status(type);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_PsChargeProcessPoolQuota(
    void *process, u32 pool_type, u64 bytes)
{
    return whisky_nt_pool_quota_change(process, pool_type == 1, bytes, false);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_PsChargeProcessPagedPoolQuota(
    void *process, u64 bytes)
{
    return whisky_nt_pool_quota_change(process, 1, bytes, false);
}

static u32 WHISKY_NT_MS_ABI whisky_nt_PsChargeProcessNonPagedPoolQuota(
    void *process, u64 bytes)
{
    return whisky_nt_pool_quota_change(process, 0, bytes, false);
}

static void WHISKY_NT_MS_ABI whisky_nt_PsChargePoolQuota(
    void *process, u32 pool_type, u64 bytes)
{
    u32 status = whisky_nt_PsChargeProcessPoolQuota(process, pool_type, bytes);

    if ((s32)status < 0) {
        struct whisky_seh_exception_record record = {
            .code = status, .flags = 1, /* RtlRaiseStatus: noncontinuable */
        };

        whisky_seh_raise_import_exception(&record);
    }
}

static void WHISKY_NT_MS_ABI whisky_nt_PsReturnPoolQuota(
    void *process, u32 pool_type, u64 bytes)
{
    whisky_nt_pool_quota_change(process, pool_type == 1, bytes, true);
}

static void WHISKY_NT_MS_ABI whisky_nt_PsReturnProcessPagedPoolQuota(
    void *process, u64 bytes)
{
    whisky_nt_pool_quota_change(process, 1, bytes, true);
}

static void WHISKY_NT_MS_ABI whisky_nt_PsReturnProcessNonPagedPoolQuota(
    void *process, u64 bytes)
{
    whisky_nt_pool_quota_change(process, 0, bytes, true);
}

/* +2121a4/+2124fa adds the 16-byte header and optional cache padding.
 * The raw +111d0/+11b40 tables are identity through 0x400, then round
 * through 0x800 in 0x40 classes and through 0xf80 in 0x80 classes.
 * +21236d publishes that class's count in 16-byte header units.
 * Larger allocations take the separate lower path; +20a593/+20a758
 * returns their page-aligned pointer without a process quota charge. */
static u64 whisky_nt_pool_allocation_charge(u32 pool_type, size_t size)
{
    size_t block;

    if (size > 0xfe0)
        return 0;
    block = max_t(size_t, size, 1) + 16;
    if ((pool_type & WHISKY_NT_POOL_CACHE_ALIGNED) &&
        block + whisky_nt_pool_cache_alignment <= 0xfe0)
        block += whisky_nt_pool_cache_alignment;
    block = ALIGN(block, 16);
    if (block > 0x400 && block <= 0x800)
        block = ALIGN(block, 0x40);
    else if (block > 0x800 && block <= 0xf80)
        block = ALIGN(block, 0x80);
    return block;
}

static u32 whisky_nt_pool_bill_allocation(void *pointer)
{
    struct whisky_nt_pool_allocation *allocation;
    struct whisky_nt_object *owner;
    unsigned long flags;
    void *body;
    u64 bytes;
    bool charged;

    /* The pointer has not been published to its caller yet. The pool
     * index supplies metadata only; it does not infer an owner on free. */
    spin_lock_irqsave(&whisky_nt_pool_lock, flags);
    allocation = xa_load(&whisky_nt_pool_allocations,
                         (unsigned long)pointer >> 4);
    spin_unlock_irqrestore(&whisky_nt_pool_lock, flags);
    if (WARN_ON_ONCE(!allocation || allocation->user_pointer != pointer))
        return WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    bytes = whisky_nt_pool_allocation_charge(allocation->pool_type,
                                              allocation->requested_size);
    if (!bytes)
        return WHISKY_NT_STATUS_SUCCESS;
    body = whisky_nt_PsGetCurrentProcess();
    owner = whisky_reference_native_body_state(body, WHISKY_NT_OBJECT_PROCESS,
                                               true);
    if (!owner)
        whisky_nt_raise_access_violation((void *)((unsigned long)body +
            offsetof(struct whisky_nt_eprocess_layout, quota_block)), false);
    if (owner->process_quota_system) {
        whisky_object_put(owner);
        return WHISKY_NT_STATUS_SUCCESS;
    }
    spin_lock_irqsave(&whisky_nt_pool_quota_lock, flags);
    charged = whisky_nt_pool_quota_charge_locked(owner->native_body, false,
                                                  allocation->pool_type & 1,
                                                  bytes);
    spin_unlock_irqrestore(&whisky_nt_pool_quota_lock, flags);
    if (!charged) {
        whisky_object_put(owner);
        return 0xc0000044U;
    }
    allocation->quota_bytes = bytes;
    allocation->quota_owner = owner;
    return WHISKY_NT_STATUS_SUCCESS;
}

static void whisky_nt_pool_return_allocation_quota(
    struct whisky_nt_pool_allocation *allocation)
{
    struct whisky_nt_object *owner = allocation->quota_owner;
    unsigned long flags;

    if (!owner)
        return;
    allocation->quota_owner = NULL;
    spin_lock_irqsave(&whisky_nt_pool_quota_lock, flags);
    whisky_nt_pool_quota_return_locked(owner->native_body, false,
        allocation->pool_type & 1, allocation->quota_bytes);
    spin_unlock_irqrestore(&whisky_nt_pool_quota_lock, flags);
    whisky_object_put(owner);
}

static bool whisky_nt_pool_quota_process_init(struct whisky_nt_object *object,
                                             bool system)
{
    struct whisky_nt_eprocess_layout *process = object->native_body;
    struct whisky_nt_pool_quota_block *block = &whisky_nt_default_pool_quota;
    unsigned long flags;
    bool ok = false;

    spin_lock_irqsave(&whisky_nt_pool_quota_lock, flags);
    if (block->references != U32_MAX && block->processes != U32_MAX) {
        ++block->references;
        ++block->processes;
        process->quota_block = block;
        object->process_quota_live = true;
        object->process_quota_system = system;
        ok = true;
    }
    spin_unlock_irqrestore(&whisky_nt_pool_quota_lock, flags);
    return ok;
}

/* AlpcpDestroyProcessContext +6613a8 drains +818 during rundown and final
 * deletion. A late resource return can refill the cache between them. */
static void whisky_nt_pool_quota_drain_locked(struct whisky_nt_object *object)
{
    struct whisky_nt_eprocess_layout *process = object->native_body;
    u64 *credit = (u64 *)(process->alpc_context + 0x18);

    lockdep_assert_held(&whisky_nt_pool_quota_lock);
    whisky_nt_pool_quota_return_locked(process, object->process_quota_system, 1, *credit);
    *credit = 0;
}

static void whisky_nt_pool_quota_process_rundown(struct whisky_nt_object *object)
{
    struct whisky_nt_eprocess_layout *process = object->native_body;
    struct whisky_nt_pool_quota_block *block = process->quota_block;
    unsigned long flags;

    spin_lock_irqsave(&whisky_nt_pool_quota_lock, flags);
    if (object->process_quota_live) {
        whisky_nt_pool_quota_drain_locked(object);
        if (!WARN_ON_ONCE(!block->processes))
            --block->processes;
        object->process_quota_live = false;
    }
    spin_unlock_irqrestore(&whisky_nt_pool_quota_lock, flags);
}

static void whisky_nt_pool_quota_process_destroy(struct whisky_nt_object *object)
{
    struct whisky_nt_eprocess_layout *process = object->native_body;
    struct whisky_nt_pool_quota_block *block = process->quota_block;
    unsigned long flags;

    whisky_nt_pool_quota_process_rundown(object);
    spin_lock_irqsave(&whisky_nt_pool_quota_lock, flags);
    whisky_nt_pool_quota_drain_locked(object);
    WARN_ON_ONCE(process->process_quota_usage[0] || process->process_quota_usage[1]);
    if (!WARN_ON_ONCE(!block->references))
        --block->references;
    process->quota_block = NULL;
    spin_unlock_irqrestore(&whisky_nt_pool_quota_lock, flags);
}

static void whisky_nt_pool_quota_shutdown_check(void)
{
    const struct whisky_nt_pool_quota_block *block = &whisky_nt_default_pool_quota;

    WARN_ON_ONCE(block->references || block->processes);
    for (unsigned int type = 0; type < ARRAY_SIZE(block->entries); ++type)
        WARN_ON_ONCE(block->entries[type].usage);
}

#endif
