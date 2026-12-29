/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "whisky_nt_audit.h"

#define AUDIT_QUEUE_MINIMUM 8192
#define AUDIT_QUEUE_MAXIMUM 12288
#define AUDIT_RECORD_MAXIMUM SZ_1M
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
    u8 wire[] __aligned(8);
};

struct audit_cursor {
    u8 *wire;
    size_t offset;
    size_t limit;
};

static DEFINE_SPINLOCK(audit_lock);
static DEFINE_MUTEX(audit_delivery_lock);
static LIST_HEAD(audit_passive);
static LIST_HEAD(audit_dispatch);
static const struct whisky_nt_audit_endpoint *audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_COUNT];
static bool audit_closed, audit_policy_ready, audit_discarding;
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
        return audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_LSA];
    return audit_endpoints[WHISKY_NT_AUDIT_CHANNEL_ETW];
}

static void audit_kick(void)
{
    if (!audit_closed && audit_recipient(audit_head()))
        schedule_work(&audit_work);
}

static void audit_deliver(struct work_struct *work)
{
    const struct whisky_nt_audit_endpoint *recipient;
    struct whisky_nt_audit_parameters *wire;
    struct audit_node *node;
    unsigned long flags;
    int result;

    for (;;) {
        mutex_lock(&audit_delivery_lock);
        spin_lock_irqsave(&audit_lock, flags);
        node = audit_head();
        recipient = audit_closed ? NULL : audit_recipient(node);
        if (!recipient) {
            spin_unlock_irqrestore(&audit_lock, flags);
            mutex_unlock(&audit_delivery_lock);
            return;
        }
        list_del(&node->link);
        spin_unlock_irqrestore(&audit_lock, flags);
        wire = (void *)node->wire;
        result = recipient->deliver(wire, recipient->context);
        spin_lock_irqsave(&audit_lock, flags);
        audit_finished = node->sequence;
        --audit_outstanding;
        spin_unlock_irqrestore(&audit_lock, flags);
        mutex_unlock(&audit_delivery_lock);
        if (result)
            pr_warn_ratelimited("whisky_ntmm: audit delivery failed id=%#x status=%d\n",
                                wire->id, result);
        kfree(node);
        cond_resched();
    }
}

int whisky_nt_audit_submit(const struct whisky_nt_audit_parameters *record,
                           bool dispatch)
{
    struct audit_cursor cursor = { .limit = AUDIT_RECORD_MAXIMUM };
    struct whisky_nt_audit_parameters *wire;
    struct audit_node *node;
    unsigned long flags;
    size_t length, head_length;
    u32 recovered = 0;
    int result;

    if (!record || record->count > ARRAY_SIZE(record->entries) ||
        (record->flags & WHISKY_NT_AUDIT_SELF_RELATIVE))
        return -EINVAL;
    spin_lock_irqsave(&audit_lock, flags);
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
    if (!audit_policy_ready && (wire->flags & WHISKY_NT_AUDIT_LSA)) {
        result = 1;
        goto unlock;
    }
    if (wire->id != AUDIT_DISCARD_EVENT) {
        if (audit_discarding && audit_outstanding < AUDIT_QUEUE_MINIMUM) {
            audit_discarding = false;
            recovered = audit_dropped;
            audit_dropped = 0;
        }
        if (audit_discarding || audit_outstanding >= AUDIT_QUEUE_MAXIMUM) {
            audit_discarding = true;
            ++audit_dropped;
            result = -ENOSPC;
            goto unlock;
        }
    }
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
    mutex_lock(&audit_delivery_lock);
    spin_lock_irqsave(&audit_lock, flags);
    if (audit_closed)
        result = -ESHUTDOWN;
    else if (audit_endpoints[channel])
        result = -EBUSY;
    else {
        audit_endpoints[channel] = endpoint;
        audit_kick();
    }
    spin_unlock_irqrestore(&audit_lock, flags);
    mutex_unlock(&audit_delivery_lock);
    return result;
}

void whisky_nt_audit_detach(enum whisky_nt_audit_channel channel,
                             const struct whisky_nt_audit_endpoint *endpoint)
{
    unsigned long flags;

    if ((unsigned int)channel >= WHISKY_NT_AUDIT_CHANNEL_COUNT || !endpoint)
        return;
    mutex_lock(&audit_delivery_lock);
    spin_lock_irqsave(&audit_lock, flags);
    if (audit_endpoints[channel] == endpoint) {
        audit_endpoints[channel] = NULL;
        if (channel == WHISKY_NT_AUDIT_CHANNEL_LSA) {
            audit_policy_ready = false;
            memset(audit_subcategories, 0, sizeof(audit_subcategories));
            memset(audit_categories, 0, sizeof(audit_categories));
        }
    }
    spin_unlock_irqrestore(&audit_lock, flags);
    mutex_unlock(&audit_delivery_lock);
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


void whisky_nt_audit_shutdown(void)
{
    struct audit_node *node, *next;
    unsigned long flags;
    LIST_HEAD(retired);

    mutex_lock(&audit_delivery_lock);
    spin_lock_irqsave(&audit_lock, flags);
    audit_closed = true;
    audit_policy_ready = false;
    memset(audit_endpoints, 0, sizeof(audit_endpoints));
    list_splice_tail_init(&audit_passive, &retired);
    list_splice_tail_init(&audit_dispatch, &retired);
    audit_outstanding = 0;
    spin_unlock_irqrestore(&audit_lock, flags);
    mutex_unlock(&audit_delivery_lock);
    cancel_work_sync(&audit_work);

    list_for_each_entry_safe(node, next, &retired, link) {
        list_del(&node->link);
        kfree(node);
    }
}
