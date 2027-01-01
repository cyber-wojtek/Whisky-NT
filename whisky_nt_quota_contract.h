/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_QUOTA_CONTRACT_H
#define WHISKY_NT_QUOTA_CONTRACT_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

/* +a6f1bc initialization, +27c5c0 charge and +2175a0 return.
 * All four entries use the same block ledger. Only entries 0 and 1 have
 * per-process usage and peak slots. Entry 3 accounts working-set pages,
 * not bytes. The caller supplies serialization and owns block/process life. */
struct whisky_nt_pool_quota_entry {
    u64 usage;
    u64 peak;
    u8 reserved_10[0x30];
    u64 limit;
    u64 returned;
    void *growth_link; /* Flink of the growth list, not a callback. */
    u8 reserved_58[0x28];
};

struct whisky_nt_pool_quota_block {
    struct whisky_nt_pool_quota_entry entries[4];
    u32 references;
    u32 processes;
};

static_assert(sizeof(struct whisky_nt_pool_quota_entry) == 0x80, "quota entry size");
static_assert(offsetof(struct whisky_nt_pool_quota_entry, limit) == 0x40, "quota limit offset");
static_assert(offsetof(struct whisky_nt_pool_quota_entry, returned) == 0x48, "quota returned-credit offset");
static_assert(offsetof(struct whisky_nt_pool_quota_entry, growth_link) == 0x50, "quota growth-list offset");
static_assert(offsetof(struct whisky_nt_pool_quota_block, references) == 0x200, "quota references offset");
static_assert(offsetof(struct whisky_nt_pool_quota_block, processes) == 0x204, "quota processes offset");

static inline u32 whisky_nt_quota_denial_status(unsigned int type)
{
    static const u32 status[4] = {
        0xc0000044U, 0xc0000044U, 0xc000012cU, 0xc00000a1U,
    };

    return status[type];
}

/* Default-block/no-growth contract only. No capacity or private block is
 * manufactured here. Reject before every write on limit/overflow failure.
 * Per-process addition intentionally wraps at 64 bits like target XADD. */
static inline bool whisky_nt_quota_try_charge(
    struct whisky_nt_pool_quota_block *block, u64 *process_usage,
    u64 *process_peak, unsigned int type, u64 amount)
{
    struct whisky_nt_pool_quota_entry *entry = &block->entries[type];
    u64 total = entry->usage + amount;

    if (total < entry->usage || total > entry->limit)
        return false;
    entry->usage = total;
    if (entry->peak < total)
        entry->peak = total;
    if (type < 2 && process_usage) {
        process_usage[type] += amount;
        if (process_peak[type] < process_usage[type])
            process_peak[type] = process_usage[type];
    }
    return true;
}

/* +21765f..+2176ce, serialized by the caller. A nonzero growth-list
 * link enables reclaiming at most one threshold from the unused limit.
 * Return credit for the owner to deliver through the type callback BEFORE
 * draining usage. This helper owns no capacity and invokes no callback. */
static inline u64 whisky_nt_quota_reclaim_return(
    struct whisky_nt_pool_quota_entry *entry, u64 threshold, u64 amount)
{
    u64 reclaim, credit;

    if (!entry->growth_link || entry->usage >= entry->limit ||
        entry->limit - entry->usage <= threshold)
        return 0;
    reclaim = amount < threshold ? amount : threshold;
    entry->limit -= reclaim;
    entry->returned += reclaim;
    if (entry->returned <= threshold)
        return 0;
    credit = entry->returned;
    entry->returned = 0;
    return credit;
}

struct whisky_nt_quota_retirement {
    u64 amount;
    bool unlink;
};

/* +5f7148/+7f1216, after the final block reference is claimed. The caller
 * excludes credit/list reclamation and retains storage through delivery and
 * unlink. Only initialized metadata flags5/5/0/0 select retirement credit.
 * This plans the transfer; it neither invokes capacity callbacks nor frees. */
static inline struct whisky_nt_quota_retirement whisky_nt_quota_retire_credit(
    struct whisky_nt_pool_quota_entry *entry, unsigned int type)
{
    struct whisky_nt_quota_retirement request = {0};

    if (type >= 2)
        return request;
    request.unlink = entry->growth_link != NULL;
    if (!(entry->limit + entry->returned))
        return request;
    request.amount = entry->limit;
    if (request.unlink) {
        request.amount += entry->returned;
        entry->returned = 0;
        entry->limit = 0;
    }
    return request;
}

/* +2175a0/+422394 drains this block before spilling into the default block.
 * Return the exact unreturned remainder for the caller's QUOTA_UNDERFLOW
 * bugcheck. Process usage changes only after the full return succeeds;
 * peaks remain unchanged even when both block ledgers are exhausted.
 * The caller separately handles the credit prelude and callback ownership. */
static inline u64 whisky_nt_quota_return_amount(
    struct whisky_nt_pool_quota_block *block,
    struct whisky_nt_pool_quota_block *default_block, u64 *process_usage,
    unsigned int type, u64 amount)
{
    struct whisky_nt_pool_quota_entry *entry = &block->entries[type];
    u64 take = amount < entry->usage ? amount : entry->usage;
    u64 remaining = amount - take;

    entry->usage -= take;
    if (remaining && block != default_block) {
        entry = &default_block->entries[type];
        take = remaining < entry->usage ? remaining : entry->usage;
        entry->usage -= take;
        remaining -= take;
    }
    if (remaining)
        return remaining;
    if (type < 2 && process_usage)
        process_usage[type] -= amount;
    return 0;
}

#endif
