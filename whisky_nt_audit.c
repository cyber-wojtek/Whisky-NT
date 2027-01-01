/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/build_bug.h>
#include <linux/completion.h>
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>

#include "whisky_nt_audit.h"

#define AUDIT_DISCARD_EVENT 0x1204

static_assert(sizeof(struct whisky_nt_audit_parameter) == 0x20);
static_assert(offsetof(struct whisky_nt_audit_parameter, address) == 0x18);
static_assert(offsetof(struct whisky_nt_audit_parameters, entries) == 0x18);

struct audit_string {
    u16 length;
    u16 maximum_length;
    u32 padding;
    u64 buffer;
};

struct audit_sid_list {
    u32 count;
    u32 padding;
    u64 entries;
};

struct audit_sid_entry {
    u64 metadata;
    u64 sid;
};

struct audit_node {
    struct list_head link;
    u32 sequence;
    u64 destination;
    u8 wire[] __aligned(8);
};

struct audit_cursor {
    u8 *wire;
    size_t offset;
    size_t limit;
};

static DEFINE_SPINLOCK(audit_lock);
static DEFINE_MUTEX(audit_delivery_lock);
static DEFINE_MUTEX(audit_endpoint_lock);
/* The host queue is not shared with server silos. Provider ownership
 * (+0xfe8) does not imply a writable logger (+0xfe0). Generations survive
 * address reuse. All security control transitions hold audit_endpoint_lock. */
static struct {
    const struct whisky_nt_security_refs *refs;
    const void *provider_process;
    const void *logger_process;
    u64 generation, provider, logger;
} security_etw;
static const struct whisky_nt_audit_endpoint *audit_borrowed; /* audit_lock */
static DECLARE_COMPLETION(security_idle);
static LIST_HEAD(audit_passive);
static LIST_HEAD(audit_dispatch);
static const struct whisky_nt_audit_endpoint *audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_COUNT];
static struct whisky_nt_audit_failures audit_failures[WHISKY_NT_AUDIT_CHANNEL_COUNT];

void whisky_nt_audit_get_failures(enum whisky_nt_audit_channel channel,
                                  struct whisky_nt_audit_failures *out)
{
    unsigned long flags;

    if (!out || (unsigned int)channel >= WHISKY_NT_AUDIT_CHANNEL_COUNT)
        return;
    spin_lock_irqsave(&audit_lock, flags);
    *out = audit_failures[channel];
    spin_unlock_irqrestore(&audit_lock, flags);
}

static bool audit_closed, audit_policy_ready, audit_discarding;
/* Serializes command publication, endpoint removal and replacement. No
 * delivery callback takes this lock. Never wait here holding an ALPC lock. */
static DEFINE_MUTEX(rm_lock);
static LIST_HEAD(rm_bindings);
static u64 audit_destination; /* audit_lock, zero for direct fixture attachments */
static u64 rm_generation; /* serialized by rm_lock across all silos */
static struct whisky_nt_audit_settings audit_settings = {
    .minimum = 8192,
    .maximum = 12288,
};

/* SepAdtInitializeCrashOnFail and SepAdtInitializeBounds, build 19045.2965.
 * Out-of-range DWORDs preserve the last setting. Check order before
 * subtracting since both watermarks are unsigned. */
void whisky_nt_audit_configure(u32 crash, u32 maximum, u32 minimum)
{
    unsigned long flags;

    spin_lock_irqsave(&audit_lock, flags);
    if (!audit_closed) {
        if (crash <= 2)
            audit_settings.crash_on_fail = crash == 1;
        if (minimum >= 16 && minimum < maximum && maximum - minimum >= 16) {
            audit_settings.minimum = minimum;
            audit_settings.maximum = maximum;
        }
    }
    spin_unlock_irqrestore(&audit_lock, flags);
}

void whisky_nt_audit_get_settings(struct whisky_nt_audit_settings *out)
{
    unsigned long flags;

    spin_lock_irqsave(&audit_lock, flags);
    *out = audit_settings;
    spin_unlock_irqrestore(&audit_lock, flags);
}

static u8 audit_subcategories[WHISKY_NT_AUDIT_SUBCATEGORIES][2];
static u8 audit_categories[WHISKY_NT_AUDIT_CATEGORIES];
static u32 audit_produced, audit_finished, audit_outstanding, audit_dropped;
static void audit_deliver(struct work_struct *work);
static DECLARE_WORK(audit_work, audit_deliver);

/* In the sizing pass wire is NULL. The packing pass enforces the original
 * limit independently, including when an input string or list changes. */
static int audit_reserve(struct audit_cursor *cursor, size_t length)
{
    if (length > cursor->limit - cursor->offset)
        return -E2BIG;
    cursor->offset += length;
    return 0;
}

static int audit_bytes(struct audit_cursor *cursor, u64 source, size_t length)
{
    size_t offset = cursor->offset;
    int result = audit_reserve(cursor, ALIGN(length, 8));

    if (result)
        return result;
    if (length && (!source || (cursor->wire &&
            copy_from_kernel_nofault(cursor->wire + offset,
                                     (const void *)source, length))))
        return -EFAULT;
    return 0;
}

static int audit_string(struct audit_cursor *cursor,
                        const struct whisky_nt_audit_parameter *parameter)
{
    size_t offset = cursor->offset;
    struct audit_string source, wire = {};
    int result;

    if (copy_from_kernel_nofault(&source, parameter->address, sizeof(source)))
        return -EFAULT;
    if ((source.length & 1) || source.length > source.maximum_length ||
        sizeof(wire) + source.length > parameter->length)
        return -EINVAL;
    result = audit_reserve(cursor, sizeof(wire));
    if (result)
        return result;
    wire.length = source.length;
    wire.maximum_length = source.length;
    wire.buffer = cursor->offset;
    result = audit_bytes(cursor, source.buffer, source.length);
    if (!result && cursor->wire)
        memcpy(cursor->wire + offset, &wire, sizeof(wire));
    return result;
}

static int audit_sid_list(struct audit_cursor *cursor,
                          const struct whisky_nt_audit_parameter *parameter)
{
    size_t offset = cursor->offset;
    struct audit_sid_list input, wire;
    int result;

    if (copy_from_kernel_nofault(&input, parameter->address, sizeof(input)))
        return -EFAULT;
    result = audit_reserve(cursor, sizeof(input) +
                           (size_t)input.count * sizeof(struct audit_sid_entry));
    if (result)
        return result;
    if (input.count && !input.entries)
        return -EFAULT;
    wire.count = input.count;
    wire.padding = 0;
    wire.entries = input.count ? offset + sizeof(input) : 0;
    if (cursor->wire)
        memcpy(cursor->wire + offset, &wire, sizeof(wire));
    for (u32 index = 0; index < input.count; ++index) {
        size_t member_offset = (size_t)index * sizeof(struct audit_sid_entry);
        struct audit_sid_entry member;
        u8 header[2];
        u64 sid_offset = cursor->offset;

        if (copy_from_kernel_nofault(&member,
                (const void *)(input.entries + member_offset), sizeof(member)) ||
            !member.sid || copy_from_kernel_nofault(header,
                (const void *)member.sid, sizeof(header)))
            return -EFAULT;
        if (header[0] != 1 || header[1] > 15)
            return -EINVAL;
        result = audit_bytes(cursor, member.sid, 8 + 4 * header[1]);
        if (result)
            return result;
        if (cursor->wire) {
            member.sid = sid_offset;
            memcpy(cursor->wire + wire.entries + member_offset,
                   &member, sizeof(member));
        }
    }
    return 0;
}

static int audit_pack(const struct whisky_nt_audit_parameters *record,
                      struct audit_cursor *cursor, size_t *total)
{
    struct whisky_nt_audit_parameters *wire = (void *)cursor->wire;
    size_t reserved = cursor->offset;

    if (wire)
        memcpy(wire, record, reserved);
    for (u32 index = 0; index < record->count; ++index) {
        const struct whisky_nt_audit_parameter *entry = &record->entries[index];
        size_t offset = cursor->offset;
        size_t span = ALIGN((size_t)entry->length, 8);
        int result = 0;

        if (wire && (entry->type == 22 || entry->type == 32))
            wire->flags |= WHISKY_NT_AUDIT_LSA;
        switch (entry->type) {
        case 1:
        case 2:
        case 34:
            result = audit_string(cursor, entry);
            break;
        case 4:
        case 8:
        case 9:
        case 13:
        case 23:
        case 24:
        case 28:
        case 29:
        case 30:
        case 31:
        case 32:
        case 33:
            result = audit_bytes(cursor, (u64)entry->address, entry->length);
            break;
        case 17:
            result = audit_sid_list(cursor, entry);
            span = cursor->offset - offset;
            break;
        default:
            /* Scalars reserve space in Length without advancing the cursor. */
            offset = 0;
            break;
        }
        if (result)
            return result;
        if (span > cursor->limit - reserved)
            return -E2BIG;
        reserved += span;
        if (wire && offset)
            wire->entries[index].offset = offset;
    }
    *total = reserved;
    if (cursor->offset > reserved)
        return -EINVAL;
    if (wire) {
        wire->length = reserved;
        wire->flags |= WHISKY_NT_AUDIT_SELF_RELATIVE;
    }
    return 0;
}

static struct audit_node *audit_head(void)
{
    struct audit_node *node;

    node = list_first_entry_or_null(&audit_passive, struct audit_node, link);
    if (node && node->sequence == audit_finished + 1)
        return node;
    node = list_first_entry_or_null(&audit_dispatch, struct audit_node, link);
    if (node && node->sequence == audit_finished + 1)
        return node;
    return NULL;
}

static const struct whisky_nt_audit_endpoint *audit_recipient(const struct audit_node *node)
{
    if (!node || !audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW])
        return NULL;
    if (((const struct whisky_nt_audit_parameters *)node->wire)->flags & WHISKY_NT_AUDIT_LSA)
        return audit_policy_ready ? audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_LSA] : NULL;
    return audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW];
}

static void audit_kick(void)
{
    if (!audit_closed && audit_recipient(audit_head()))
        schedule_work(&audit_work);
}

/* Sizes belong to packaged ETW data descriptors, not the wire buffer.
 * Bound each addition before it can wrap. */
s32 whisky_nt_audit_check_payload(const u32 *sizes, size_t count,
                                   enum whisky_nt_audit_stage *stage)
{
    u32 remaining = 0xdc00;

    if (!stage)
        return (s32)0xc000000dU;
    *stage = WHISKY_AUDIT_PACKAGING;
    if (count && !sizes)
        return (s32)0xc000000dU;
    for (size_t i = 0; i < count; ++i) {
        if (sizes[i] > remaining) {
            *stage = WHISKY_AUDIT_OVERSIZE;
            return (s32)0x80000005U;
        }
        remaining -= sizes[i];
    }
    return 0;
}

static void audit_deliver(struct work_struct *work)
{
    const struct whisky_nt_audit_endpoint *recipient;
    struct whisky_nt_audit_parameters *wire;
    struct audit_node *node;
    unsigned long flags;
    s32 result;

    for (;;) {
        enum whisky_nt_audit_stage stage = WHISKY_AUDIT_PACKAGING;
        bool stale, invoke_failure = false;
        unsigned int channel;

        mutex_lock(&audit_delivery_lock);
        spin_lock_irqsave(&audit_lock, flags);
        node = audit_head();
        recipient = audit_closed ? NULL : audit_recipient(node);
        if (!recipient) {
            spin_unlock_irqrestore(&audit_lock, flags);
            mutex_unlock(&audit_delivery_lock);
            return;
        }
        if (recipient == audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW])
            reinit_completion(&security_idle);
        stale = (((struct whisky_nt_audit_parameters *)node->wire)->flags &
                 WHISKY_NT_AUDIT_LSA) && node->destination != audit_destination;
        audit_borrowed = recipient;
        list_del(&node->link);
        spin_unlock_irqrestore(&audit_lock, flags);
        wire = (void *)node->wire;
        channel = (wire->flags & WHISKY_NT_AUDIT_LSA) ?
            WHISKY_NT_AUDIT_CHANNEL_LSA : WHISKY_NT_AUDIT_CHANNEL_ETW;
        result = stale ? (s32)0xc0000037U :
                 recipient->deliver(wire, recipient->context,
                                    channel == WHISKY_NT_AUDIT_CHANNEL_ETW ?
                                    &stage : NULL);
        spin_lock_irqsave(&audit_lock, flags);
        /* SepRmCallLsa cold RVA 0x474bbc accounts a rejected write before
         * releasing the item. Missing recipients never dequeue it. */
        if (result < 0) {
            struct whisky_nt_audit_failures *failure = &audit_failures[channel];

            ++failure->count;
            failure->last_status = result;
            failure->last_id = wire->id;
            failure->failed_sequence = node->sequence;
            failure->retired_at_failure = audit_finished;
            if (channel == WHISKY_NT_AUDIT_CHANNEL_ETW) {
                /* AdtpWriteToEtw RVAs 7b3c8d and 7b3d61. */
                if ((stage == WHISKY_AUDIT_OVERSIZE && (u32)result == 0x80000005U) ||
                    (stage == WHISKY_AUDIT_SECURITY_WRITE && (u32)result == 0xc00002feU))
                    ++failure->suppressed;
                else {
                    ++failure->escalations;
                    invoke_failure = true;
                }
            }
        }
        if (invoke_failure && recipient->audit_failed) {
            spin_unlock_irqrestore(&audit_lock, flags);
            recipient->audit_failed(result, recipient->context);
            spin_lock_irqsave(&audit_lock, flags);
        }
        if (channel == WHISKY_NT_AUDIT_CHANNEL_ETW)
            complete(&security_idle);
        audit_borrowed = NULL;
        audit_finished = node->sequence;
        --audit_outstanding;
        spin_unlock_irqrestore(&audit_lock, flags);
        mutex_unlock(&audit_delivery_lock);
        if (result < 0)
            pr_warn_ratelimited("whisky_ntmm: audit delivery failed id=%#x status=%d\n",
                                wire->id, result);
        kfree(node);
        cond_resched();
    }
}

int whisky_nt_audit_submit(const struct whisky_nt_audit_parameters *record,
                           bool dispatch)
{
    struct audit_cursor cursor = { .limit = WHISKY_NT_AUDIT_MAXIMUM };
    struct whisky_nt_audit_parameters *wire;
    struct audit_node *node;
    unsigned long flags;
    size_t length, head_length;
    u64 destination;
    u32 recovered = 0;
    int result;

    if (!record || record->count > ARRAY_SIZE(record->entries) ||
        (record->flags & WHISKY_NT_AUDIT_SELF_RELATIVE))
        return -EINVAL;
    spin_lock_irqsave(&audit_lock, flags);
    destination = audit_destination;
    result = audit_closed ? -ESHUTDOWN :
             !audit_policy_ready && (record->flags & WHISKY_NT_AUDIT_LSA) ? 1 : 0;
    spin_unlock_irqrestore(&audit_lock, flags);
    if (result)
        return result;

    head_length = offsetof(struct whisky_nt_audit_parameters, entries) +
                  record->count * sizeof(record->entries[0]);
    cursor.offset = head_length;
    result = audit_pack(record, &cursor, &length);
    if (result)
        return result;
    node = kzalloc(struct_size(node, wire, length),
                   dispatch ? GFP_ATOMIC : GFP_KERNEL);
    if (!node)
        return -ENOMEM;
    wire = (void *)node->wire;
    cursor = (struct audit_cursor) {
        .wire = node->wire, .offset = head_length, .limit = length,
    };
    result = audit_pack(record, &cursor, &length);
    if (result)
        goto free_node;

    spin_lock_irqsave(&audit_lock, flags);
    if (audit_closed) {
        result = -ESHUTDOWN;
        goto unlock;
    }
    /* Packing can sleep. Never move a captured record to a replacement
     * session if the original endpoint detached during the copy. */
    if ((wire->flags & WHISKY_NT_AUDIT_LSA) &&
        (!audit_policy_ready || destination != audit_destination)) {
        result = 1;
        goto unlock;
    }
    if (wire->id != AUDIT_DISCARD_EVENT) {
        if (audit_discarding && audit_outstanding < audit_settings.minimum) {
            audit_discarding = false;
            recovered = audit_dropped;
            audit_dropped = 0;
        }
        if (audit_discarding || audit_outstanding >= audit_settings.maximum) {
            audit_discarding = true;
            ++audit_dropped;
            result = -ENOSPC;
            goto unlock;
        }
    }
    if (wire->flags & WHISKY_NT_AUDIT_LSA)
        node->destination = audit_destination;
    node->sequence = ++audit_produced;
    list_add_tail(&node->link, dispatch ? &audit_dispatch : &audit_passive);
    ++audit_outstanding;
    audit_kick();
unlock:
    spin_unlock_irqrestore(&audit_lock, flags);
    if (recovered)
        pr_warn_ratelimited("whisky_ntmm: audit queue discarded %u records\n", recovered);
    if (!result)
        return 0;
free_node:
    kfree(node);
    return result;
}

int whisky_nt_audit_attach(enum whisky_nt_audit_channel channel,
                           const struct whisky_nt_audit_endpoint *endpoint)
{
    unsigned long flags;
    int result = 0;

    if ((unsigned int)channel >= WHISKY_NT_AUDIT_CHANNEL_COUNT ||
        !endpoint || !endpoint->deliver)
        return -EINVAL;
    mutex_lock(&audit_endpoint_lock);
    spin_lock_irqsave(&audit_lock, flags);
    if (audit_closed)
        result = -ESHUTDOWN;
    else if (channel == WHISKY_NT_AUDIT_CHANNEL_ETW)
        result = -EACCES;
    else if (audit_endpoints[channel] ||
             endpoint == audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW])
        result = -EBUSY;
    else {
        audit_endpoints[channel] = endpoint;
        audit_destination = 0;
        audit_kick();
    }
    spin_unlock_irqrestore(&audit_lock, flags);
    mutex_unlock(&audit_endpoint_lock);
    return result;
}

static void audit_clear_policy_locked(void)
{
    audit_policy_ready = false;
    memset(audit_subcategories, 0, sizeof(audit_subcategories));
    memset(audit_categories, 0, sizeof(audit_categories));
}

int whisky_nt_audit_withdraw_policy(const struct whisky_nt_audit_endpoint *owner)
{
    unsigned long flags;
    int result = 0;

    if (!owner)
        return -EINVAL;
    mutex_lock(&audit_delivery_lock);
    spin_lock_irqsave(&audit_lock, flags);
    if (audit_closed || audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_LSA] != owner)
        result = audit_closed ? -ESHUTDOWN : -ENOTCONN;
    else
        audit_clear_policy_locked();
    spin_unlock_irqrestore(&audit_lock, flags);
    mutex_unlock(&audit_delivery_lock);
    return result;
}

/* Close admission before cancelling. An unrelated LSA delivery may be
 * asleep indefinitely, so only join a worker borrowing this endpoint. */
static void audit_detach_locked(enum whisky_nt_audit_channel channel,
                                const struct whisky_nt_audit_endpoint *endpoint)
{
    unsigned long flags;
    bool borrowed;

    spin_lock_irqsave(&audit_lock, flags);
    if (audit_endpoints[channel] != endpoint) {
        spin_unlock_irqrestore(&audit_lock, flags);
        return;
    }
    audit_endpoints[channel] = NULL;
    if (channel == WHISKY_NT_AUDIT_CHANNEL_LSA)
        audit_clear_policy_locked();
    borrowed = audit_borrowed == endpoint;
    spin_unlock_irqrestore(&audit_lock, flags);
    if (endpoint->cancel)
        endpoint->cancel(endpoint->context);
    if (borrowed && channel == WHISKY_NT_AUDIT_CHANNEL_ETW)
        wait_for_completion(&security_idle);
    else if (borrowed) {
        mutex_lock(&audit_delivery_lock);
        mutex_unlock(&audit_delivery_lock);
    }
}

void whisky_nt_audit_detach(enum whisky_nt_audit_channel channel,
                             const struct whisky_nt_audit_endpoint *endpoint)
{
    if (channel != WHISKY_NT_AUDIT_CHANNEL_LSA || !endpoint)
        return;
    mutex_lock(&audit_endpoint_lock);
    audit_detach_locked(channel, endpoint);
    mutex_unlock(&audit_endpoint_lock);
}

/* EtwpRegisterSecurityProvider +0x7d0de0 denies any second owner.
 * Authorization of the calling trace operation belongs to its dispatcher.
 * Holding an object reference avoids matching a recycled process ID. */
s32 whisky_nt_security_register(const struct whisky_nt_security_refs *refs,
                                 const void *process, const void *silo, u64 *provider)
{
    const void *owner_silo;
    u8 protection;
    s32 status = (s32)0xc0000022U;

    if (!refs || !refs->get || !refs->put || !refs->describe || !process || !provider)
        return (s32)0xc000000dU;
    mutex_lock(&audit_endpoint_lock);
    if (audit_closed || silo || security_etw.provider ||
        security_etw.generation == U64_MAX || !refs->get(process))
        goto out;
    if (!refs->describe(process, &owner_silo, &protection) || owner_silo) {
        refs->put(process);
        goto out;
    }
    security_etw.refs = refs;
    security_etw.provider_process = process;
    security_etw.provider = ++security_etw.generation;
    *provider = security_etw.provider;
    status = 0;
out:
    mutex_unlock(&audit_endpoint_lock);
    return status;
}

s32 whisky_nt_security_start(u64 provider, const void *process, const void *silo,
                              const struct whisky_nt_audit_endpoint *target, u64 *logger)
{
    const struct whisky_nt_security_refs *refs;
    const void *owner_silo;
    unsigned long flags;
    u8 protection;
    s32 status = (s32)0xc0000022U;

    if (!process || !target || !target->deliver || !logger)
        return (s32)0xc000000dU;
    mutex_lock(&audit_endpoint_lock);
    refs = security_etw.refs;
    if (audit_closed || silo || !provider || provider != security_etw.provider ||
        security_etw.logger || security_etw.generation == U64_MAX ||
        target == audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_LSA] || !refs->get(process))
        goto out;
    /* EtwpCheckSecurityLoggerAccess +0x71211c uses the complete byte.
     * Conditional LSA protection 0x41 is outside the accepted set. */
    if (!refs->describe(process, &owner_silo, &protection) || owner_silo ||
        (protection != 0x31 && protection != 0x51 &&
         protection != 0x61 && protection != 0x62)) {
        refs->put(process);
        goto out;
    }
    security_etw.logger_process = process;
    security_etw.logger = ++security_etw.generation;
    *logger = security_etw.logger;
    spin_lock_irqsave(&audit_lock, flags);
    audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW] = target;
    audit_kick();
    spin_unlock_irqrestore(&audit_lock, flags);
    status = 0;
out:
    mutex_unlock(&audit_endpoint_lock);
    return status;
}

static void security_release_locked(bool provider)
{
    if (security_etw.logger) {
        security_etw.refs->put(security_etw.logger_process);
        security_etw.logger_process = NULL;
        security_etw.logger = 0;
    }
    if (provider && security_etw.provider) {
        security_etw.refs->put(security_etw.provider_process);
        security_etw.provider_process = NULL;
        security_etw.provider = 0;
        security_etw.refs = NULL;
    }
}

static void security_retire_locked(bool provider)
{
    if (security_etw.logger)
        audit_detach_locked(WHISKY_NT_AUDIT_CHANNEL_ETW,
                            audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW]);
    security_release_locked(provider);
}

void whisky_nt_security_stop(u64 logger)
{
    mutex_lock(&audit_endpoint_lock);
    if (logger && logger == security_etw.logger)
        security_retire_locked(false);
    mutex_unlock(&audit_endpoint_lock);
}

void whisky_nt_security_unregister(u64 provider)
{
    mutex_lock(&audit_endpoint_lock);
    if (provider && provider == security_etw.provider)
        security_retire_locked(true);
    mutex_unlock(&audit_endpoint_lock);
}

int whisky_nt_audit_publish_policy(const struct whisky_nt_audit_endpoint *owner,
                                  const u16 values[WHISKY_NT_AUDIT_SUBCATEGORIES],
                                  bool server_silo)
{
    static const u8 counts[] = { 5, 11, 14, 3, 6, 6, 6, 4, 4 };
    static const u8 summary[][3] = {
        { 0x44, 0x24, 0x14 }, { 0x42, 0x22, 0x12 }, { 0x41, 0x21, 0x11 },
    };
    unsigned long flags;
    unsigned int index = 0;
    int result = 0;

    if (!owner || !values)
        return -EINVAL;
    spin_lock_irqsave(&audit_lock, flags);
    if (audit_closed || audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_LSA] != owner) {
        result = audit_closed ? -ESHUTDOWN : -ENOTCONN;
        goto out;
    }
    if (server_silo)
        goto out;
    for (unsigned int category = 0; category < ARRAY_SIZE(counts); ++category) {
        unsigned int success = 0, failure = 0;
        unsigned int count = counts[category];

        for (unsigned int entry = 0; entry < count; ++entry, ++index) {
            u16 value = values[index];

            audit_subcategories[index][0] = !!(value & 1);
            audit_subcategories[index][1] = !!(value & 2);
            success += audit_subcategories[index][0];
            failure += audit_subcategories[index][1];
        }
        audit_categories[category] = summary[!!success + (success == count)]
                                            [!!failure + (failure == count)];
    }
    audit_policy_ready = true;
    audit_kick();
out:
    spin_unlock_irqrestore(&audit_lock, flags);
    return result;
}

bool whisky_nt_audit_should_report(u32 subcategory, u16 event_type, bool dispatch)
{
    unsigned long flags;
    unsigned int index = subcategory - 100;
    bool enabled = false;

    if (index >= ARRAY_SIZE(audit_subcategories))
        return false;
    spin_lock_irqsave(&audit_lock, flags);
    if (!audit_closed && audit_policy_ready) {
        if (event_type == 8)
            enabled = audit_subcategories[index][0];
        else if (dispatch || event_type == 16)
            enabled = audit_subcategories[index][1];
    }
    spin_unlock_irqrestore(&audit_lock, flags);
    return enabled;
}


/* Release in reverse acquisition order. The reference cleanup closes
 * reverse, command and process in that order at RVA 91e8a4. */
static void rm_release_refs(const struct whisky_nt_rm_refs *refs,
                            const void *const objects[], unsigned int acquired)
{
    while (acquired) {
        unsigned int kind = --acquired;

        if (objects[kind])
            refs->put(kind, objects[kind]);
    }
}

/* The executive launch identity and ALPC sender are independent inputs.
 * Never authorize a name, wire PID or unreferenced numeric handle. */
int whisky_nt_rm_bind(struct whisky_nt_rm_binding *binding,
                      struct whisky_nt_rm_session *session,
                      const struct whisky_nt_rm_refs *refs,
                      const void *trusted_process, const void *silo,
                      const void *client_process, const void *client_silo,
                      const void *command_port, const void *reverse_port,
                      const void *reverse_owner, u32 reverse_limit,
                      const struct whisky_nt_audit_endpoint *recipient)
{
    const void *objects[WHISKY_RM_OBJECT_COUNT] = {
        [WHISKY_RM_SILO] = silo,
        [WHISKY_RM_PROCESS] = client_process,
        [WHISKY_RM_COMMAND_PORT] = command_port,
        [WHISKY_RM_REVERSE_PORT] = reverse_port,
    };
    struct whisky_nt_rm_binding *active;
    u64 grant;
    unsigned int acquired = 0;
    int status = 0;

    if (!refs || !refs->get || !refs->put)
        return -EINVAL;
    if (!binding || !session || !command_port || !reverse_port || command_port == reverse_port ||
        !recipient || !recipient->deliver)
        return -EINVAL;
    if (!refs->authorize || !trusted_process || client_process != trusted_process ||
        reverse_owner != client_process || client_silo != silo)
        return -EACCES;
    if (reverse_limit != 512)
        return -EMSGSIZE;
    mutex_lock(&rm_lock);
    list_for_each_entry(active, &rm_bindings, link) {
        if (active == binding || active->silo == silo ||
            active->process == client_process ||
            active->command_port == command_port || active->reverse_port == reverse_port ||
            active->command_port == reverse_port || active->reverse_port == command_port) {
            status = -EBUSY;
            goto out;
        }
    }
    if (READ_ONCE(audit_closed)) {
        status = -ESHUTDOWN;
        goto out;
    }
    /* Never reissue a value, even if every object address is reused. */
    if (rm_generation == U64_MAX) {
        status = -EOVERFLOW;
        goto out;
    }
    for (; acquired < ARRAY_SIZE(objects); ++acquired) {
        if (objects[acquired] && !refs->get(acquired, objects[acquired])) {
            status = -ESTALE;
            goto out;
        }
    }
    grant = refs->authorize(refs, client_process, silo, command_port, reverse_port);
    if (!grant) {
        status = -EACCES;
        goto out;
    }
    if (!silo) {
        status = whisky_nt_audit_attach(WHISKY_NT_AUDIT_CHANNEL_LSA, recipient);
        if (status)
            goto out;
    }
    *binding = (struct whisky_nt_rm_binding) {
        .generation = ++rm_generation,
        .grant = grant,
        .refs = refs,
        .process = client_process,
        .silo = silo,
        .command_port = command_port,
        .reverse_port = reverse_port,
        .recipient = recipient,
    };
    if (!silo) {
        unsigned long flags;

        spin_lock_irqsave(&audit_lock, flags);
        audit_destination = binding->generation;
        spin_unlock_irqrestore(&audit_lock, flags);
    }
    list_add_tail(&binding->link, &rm_bindings);
    *session = (struct whisky_nt_rm_session) {
        .binding = binding,
        .generation = binding->generation,
    };
out:
    if (status)
        rm_release_refs(refs, objects, acquired);
    mutex_unlock(&rm_lock);
    return status;
}

/* Only the object registered under rm_lock may publish or retire its
 * endpoint. Comparing the opaque address before reading the caller's
 * fields also keeps stale copies from unlinking another session. */
static bool whisky_nt_rm_registered_locked(struct whisky_nt_rm_session session)
{
    struct whisky_nt_rm_binding *active;

    lockdep_assert_held(&rm_lock);
    list_for_each_entry(active, &rm_bindings, link)
        if (active == session.binding)
            return active->generation == session.generation;
    return false;
}

static void rm_retire_locked(struct whisky_nt_rm_binding *binding);

/* The AMD64 PORT_MESSAGE is 40 bytes. SepRmSetAuditEventWrkr reads the
 * first policy word at +0x2c and iterates over nine contiguous groups.
 * The message is a stable kernel capture. Never use a wire PID as owner. */
int whisky_nt_rm_command(struct whisky_nt_rm_session session,
                         const void *sender, const void *silo,
                         const void *command_port, const void *message,
                         size_t length)
{
    struct whisky_nt_rm_binding *binding = session.binding;
    const u8 *wire = message;
    u16 policy[WHISKY_NT_AUDIT_SUBCATEGORIES];
    int status;

    if (!binding || !wire)
        return -EINVAL;
    mutex_lock(&rm_lock);
    if (!whisky_nt_rm_registered_locked(session) || READ_ONCE(audit_closed)) {
        status = -ENOTCONN;
        goto out;
    }
    if (sender != binding->process || silo != binding->silo ||
        command_port != binding->command_port) {
        status = -EACCES;
        goto out;
    }
    /* Never let a foreign sender revoke a different session. Only
     * revalidate after checking all transport identities above. */
    if (!binding->grant ||
        binding->refs->authorize(binding->refs, sender, silo, command_port,
                                 binding->reverse_port) != binding->grant) {
        rm_retire_locked(binding);
        status = -EACCES;
        goto out;
    }
    if (length < 44 || length > 512 || get_unaligned_le16(wire) != length - 40 ||
        get_unaligned_le16(wire + 2) != length ||
        (get_unaligned_le16(wire + 4) & 0x7fff) != 1) {
        status = -EINVAL;
        goto out;
    }
    if (get_unaligned_le32(wire + 40) != 1) {
        status = -EOPNOTSUPP;
        goto out;
    }
    if (length < 44 + sizeof(policy)) {
        status = -EMSGSIZE;
        goto out;
    }
    if (binding->silo) {
        /* The worker writes success and skips host publication. */
        status = 0;
        goto out;
    }
    for (unsigned int i = 0; i < ARRAY_SIZE(policy); ++i)
        policy[i] = get_unaligned_le16(wire + 44 + 2 * i);
    status = whisky_nt_audit_publish_policy(binding->recipient, policy, false);
out:
    mutex_unlock(&rm_lock);
    return status;
}

static void rm_retire_locked(struct whisky_nt_rm_binding *binding)
{
    const void *objects[WHISKY_RM_OBJECT_COUNT] = {
        [WHISKY_RM_SILO] = binding->silo,
        [WHISKY_RM_PROCESS] = binding->process,
        [WHISKY_RM_COMMAND_PORT] = binding->command_port,
        [WHISKY_RM_REVERSE_PORT] = binding->reverse_port,
    };
    const struct whisky_nt_rm_refs *refs = binding->refs;

    lockdep_assert_held(&rm_lock);
    if (!binding->silo)
        whisky_nt_audit_detach(WHISKY_NT_AUDIT_CHANNEL_LSA, binding->recipient);
    list_del(&binding->link);
    memset(binding, 0, sizeof(*binding));
    rm_release_refs(refs, objects, ARRAY_SIZE(objects));
    if (refs->released)
        refs->released(refs);
}

void whisky_nt_rm_disconnect(struct whisky_nt_rm_session session)
{
    if (!session.binding)
        return;
    mutex_lock(&rm_lock);
    if (whisky_nt_rm_registered_locked(session))
        rm_retire_locked(session.binding);
    mutex_unlock(&rm_lock);
}

/* A port object is unique across both roles for all bound sessions.
 * Never identify the transport by a recycled handle or a wire PID. */
void whisky_nt_rm_port_exit(const void *port)
{
    struct whisky_nt_rm_binding *binding;

    if (!port)
        return;
    mutex_lock(&rm_lock);
    list_for_each_entry(binding, &rm_bindings, link) {
        if (binding->command_port == port || binding->reverse_port == port ||
            (binding->recipient->owns_peer &&
             binding->recipient->owns_peer(binding->recipient->context, port))) {
            rm_retire_locked(binding);
            break;
        }
    }
    mutex_unlock(&rm_lock);
}

static void rm_exit(const void *identity, bool silo)
{
    struct whisky_nt_rm_binding *binding;

    if (!identity)
        return;
    mutex_lock(&rm_lock);
    list_for_each_entry(binding, &rm_bindings, link) {
        if ((silo ? binding->silo : binding->process) == identity) {
            rm_retire_locked(binding);
            break;
        }
    }
    mutex_unlock(&rm_lock);
}

void whisky_nt_rm_process_exit(const void *process)
{
    rm_exit(process, false);
    if (!process)
        return;
    mutex_lock(&audit_endpoint_lock);
    if (process == security_etw.provider_process)
        security_retire_locked(true);
    else if (process == security_etw.logger_process)
        security_retire_locked(false);
    mutex_unlock(&audit_endpoint_lock);
}

void whisky_nt_rm_silo_exit(const void *silo)
{
    rm_exit(silo, true);
}

void whisky_nt_audit_shutdown(void)
{
    const struct whisky_nt_audit_endpoint *endpoints[WHISKY_NT_AUDIT_CHANNEL_COUNT];
    struct audit_node *node, *next;
    unsigned long flags;
    LIST_HEAD(retired);

    mutex_lock(&rm_lock);
    mutex_lock(&audit_endpoint_lock);
    spin_lock_irqsave(&audit_lock, flags);
    WRITE_ONCE(audit_closed, true);
    audit_clear_policy_locked();
    memcpy(endpoints, audit_endpoints, sizeof(endpoints));
    memset(audit_endpoints, 0, sizeof(audit_endpoints));
    spin_unlock_irqrestore(&audit_lock, flags);

    /* Close both routes before draining the shared worker. An endpoint
     * serving both channels has one transport to cancel. */
    for (unsigned int i = 0; i < ARRAY_SIZE(endpoints); ++i) {
        const struct whisky_nt_audit_endpoint *endpoint = endpoints[i];

        if (endpoint && endpoint->cancel && (!i || endpoint != endpoints[0]))
            endpoint->cancel(endpoint->context);
    }
    mutex_lock(&audit_delivery_lock);
    spin_lock_irqsave(&audit_lock, flags);
    list_splice_tail_init(&audit_passive, &retired);
    list_splice_tail_init(&audit_dispatch, &retired);
    audit_outstanding = 0;
    spin_unlock_irqrestore(&audit_lock, flags);
    mutex_unlock(&audit_delivery_lock);
    security_release_locked(true);
    mutex_unlock(&audit_endpoint_lock);
    while (!list_empty(&rm_bindings)) {
        struct whisky_nt_rm_binding *binding = list_first_entry(
            &rm_bindings, struct whisky_nt_rm_binding, link);

        rm_retire_locked(binding);
    }
    mutex_unlock(&rm_lock);
    cancel_work_sync(&audit_work);

    list_for_each_entry_safe(node, next, &retired, link) {
        list_del(&node->link);
        kfree(node);
    }
}
