/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_WHEA_REPORTS_H
#define WHISKY_WHEA_REPORTS_H

#include <linux/irq_work.h>

/* 19045.2965 WheapWorkQueueAddItem, WheapWorkQueueWorkerRoutine and
 * WheapProcessWorkQueueItem. Keep reservations through delivery. Unlike
 * the early internal-event log, these are owned, source-backed CPERs. */
#define WHISKY_WHEA_REPORT_LIMIT 32
#define WHISKY_WHEA_REPORT_BYTES SZ_1M

struct whisky_whea_report {
    struct list_head link;
    u32 size;
    u32 reserved;
    u32 flags;
    u32 busy;
    struct whisky_whea_source *source;
    u8 cper[];
};
static_assert(offsetof(struct whisky_whea_report, cper) == 0x28);

static_assert(offsetof(struct whisky_whea_report, busy) == 0x1c);
static DEFINE_SPINLOCK(whisky_report_lock);
static bool whisky_report_enabled;
struct whisky_report_builder {
    struct list_head link;
    struct task_struct *task;
};
static LIST_HEAD(whisky_report_builders);

/* A synchronous PE builder cannot wait for its own source rundown.
 * Never take the configuration mutex from such a callback. */
static bool whisky_report_building(void)
{
    struct whisky_report_builder *b;
    unsigned long flags;
    bool active = false;

    spin_lock_irqsave(&whisky_report_lock, flags);
    list_for_each_entry(b, &whisky_report_builders, link) {
        if (b->task == current) {
            active = true;
            break;
        }
    }
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    return active;
}
static unsigned int whisky_report_count, whisky_report_bytes;
static u64 whisky_report_delivered, whisky_report_failed, whisky_report_cancelled;
static void whisky_report_consume(struct work_struct *work);
static DECLARE_WORK(whisky_report_work, whisky_report_consume);

/* WheapWorkQueueAddItem +5bbd7c and WheapWorkQueueDpcRoutine
 * +5bbdc0. The interrupt callback owns no source or packet pointers.
 * It only hands the FIFO to the passive worker. An already running
 * worker can drain later additions without another interrupt. */
static bool whisky_report_deferred;
static bool whisky_report_closing;
static u64 whisky_report_high, whisky_report_dpcs, whisky_report_exhausted;

static void whisky_report_kick(void)
{
    if (!whisky_report_closing && !whisky_report_deferred &&
        whisky_report_enabled && !list_empty(&whisky_whea_work))
        schedule_work(&whisky_report_work);
}

static void whisky_report_dpc(struct irq_work *work)
{
    unsigned long flags;

    spin_lock_irqsave(&whisky_report_lock, flags);
    ++whisky_report_dpcs;
    whisky_report_deferred = false;
    whisky_report_kick();
    spin_unlock_irqrestore(&whisky_report_lock, flags);
}

static DEFINE_IRQ_WORK(whisky_report_irq, whisky_report_dpc);

static void whisky_report_enable(bool enabled)
{
    unsigned long flags;

    spin_lock_irqsave(&whisky_report_lock, flags);
    whisky_report_enabled = enabled;
    whisky_report_kick();
    spin_unlock_irqrestore(&whisky_report_lock, flags);
}

static bool whisky_report_reserve(u32 size)
{
    unsigned long flags;
    bool ok;

    spin_lock_irqsave(&whisky_report_lock, flags);
    ok = !whisky_report_closing && whisky_report_count < WHISKY_WHEA_REPORT_LIMIT &&
         size <= WHISKY_WHEA_REPORT_BYTES - whisky_report_bytes;
    if (ok) {
        ++whisky_report_count;
        whisky_report_bytes += size;
    }
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    return ok;
}

static void whisky_report_release(struct whisky_whea_source *source,
                                  struct whisky_whea_report *report, u32 size)
{
    unsigned long flags;

    /* Busy belongs to the wrapper, not to the PE callback. The source
     * claim pins its allocation through this final release. */
    if (report && (report->flags & 1))
        smp_store_release(&report->busy, 0);
    else
        kfree(report);
    spin_lock_irqsave(&whisky_report_lock, flags);
    --whisky_report_count;
    whisky_report_bytes -= size;
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    whisky_whea_put_report(source);
}

static void whisky_report_cancel(struct whisky_whea_source *source)
{
    struct whisky_whea_report *r, *next;
    unsigned long flags;
    LIST_HEAD(cancelled);

    /* Admission was closed before this scan. A builder already holding
     * a source claim must recheck under this same lock at enqueue. */
    spin_lock_irqsave(&whisky_report_lock, flags);
    list_for_each_entry_safe(r, next, &whisky_whea_work, link) {
        if (r->source == source) {
            list_move_tail(&r->link, &cancelled);
            ++whisky_report_cancelled;
        }
    }
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    list_for_each_entry_safe(r, next, &cancelled, link) {
        list_del(&r->link);
        whisky_report_release(source, r, r->size);
    }
}

/* EVENT_WHEA_ERROR at +3adc0. WheapGenerateETWEvents +5bb9c0
 * supplies the original length then at most 0xfbfb record bytes. */
static s32 whisky_report_deliver(const struct whisky_whea_report *r)
{
    static const u8 provider[16] = {
        0x79,0x35,0x56,0x7b,0xc8,0x53,0xe7,0x44,
        0x82,0x36,0x0f,0x87,0xb9,0xfe,0x65,0x94
    };
    static const u8 event[16] = {
        0x14,0,0,0x10,4,0,0,0,0,8,0,0,0,0,0,0x40
    };
    u32 length = get_unaligned_le32(r->cper + 0x14);
    struct whisky_etw_data data[2] = {
        { .address = (u64)&length, .size = sizeof(length) },
        { .address = (u64)r->cper, .size = min_t(u32, length, 0xfbfb) },
    };

    if (!trace_whisky_etw_enabled())
        return (s32)0xc00002feU;
    return whisky_etw_capture(provider, event, NULL, NULL, 2, data);
}

static void whisky_report_consume(struct work_struct *work)
{
    struct whisky_whea_report *r;
    unsigned long flags;
    s32 status;

    for (;;) {
        spin_lock_irqsave(&whisky_report_lock, flags);
        if (!whisky_report_enabled || whisky_report_deferred ||
            list_empty(&whisky_whea_work)) {
            spin_unlock_irqrestore(&whisky_report_lock, flags);
            break;
        }
        r = list_first_entry(&whisky_whea_work, struct whisky_whea_report, link);
        list_del(&r->link);
        spin_unlock_irqrestore(&whisky_report_lock, flags);

        status = whisky_report_deliver(r);
        spin_lock_irqsave(&whisky_report_lock, flags);
        if (status < 0)
            ++whisky_report_failed;
        else
            ++whisky_report_delivered;
        spin_unlock_irqrestore(&whisky_report_lock, flags);
        if (status < 0)
            pr_warn_ratelimited("whisky_ntmm: WHEA report delivery failed status=%08x\n",
                                (u32)status);
        whisky_report_release(r->source, r, r->size);
    }
}

static void whisky_report_shutdown(void)
{
    unsigned long flags;

    spin_lock_irqsave(&whisky_report_lock, flags);
    whisky_report_closing = true;
    whisky_report_enabled = false;
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    irq_work_sync(&whisky_report_irq);
    cancel_work_sync(&whisky_report_work);
    pr_info("whisky_ntmm: WHEA high=%llu deferred=%llu exhausted=%llu\n",
            whisky_report_high, whisky_report_dpcs, whisky_report_exhausted);
    pr_info("whisky_ntmm: WHEA reports delivered=%llu failed=%llu cancelled=%llu outstanding=%u bytes=%u\n",
            whisky_report_delivered, whisky_report_failed, whisky_report_cancelled,
            whisky_report_count, whisky_report_bytes);
}

static bool whisky_report_valid(const u8 *record, u32 capacity)
{
    u32 length = get_unaligned_le32(record + 0x14);
    u32 sections = get_unaligned_le16(record + 0xa);
    u32 first = 0x80 + sections * 0x48;

    if (get_unaligned_le32(record) != 0x52455043 ||
        get_unaligned_le32(record + 6) != U32_MAX ||
        length > capacity || !sections || length < first ||
        get_unaligned_le32(record + 0xc) != 2)
        return false;
    for (u32 i = 0; i < sections; ++i) {
        const u8 *section = record + 0x80 + i * 0x48;
        u32 offset = get_unaligned_le32(section);
        u32 size = get_unaligned_le32(section + 4);

        if (offset < first || offset > length || size > length - offset)
            return false;
    }
    return true;
}

/* WheapGetPreallocatedErrorRecord +5ba0c4, WheapAllocErrorRecord
 * +5b9c5c. Never wait for a busy slot or allocate above DISPATCH_LEVEL. */
static struct whisky_whea_report *
whisky_report_claim_slot(struct whisky_whea_source *source,
                         const struct whisky_whea_report *initial)
{
    u32 limit = min_t(u32, source->record_count, WHISKY_WHEA_REPORT_LIMIT);

    for (u32 i = 0; i < limit; i++) {
        struct whisky_whea_report *r = (void *)((u8 *)source->records +
                                               (size_t)i * source->stride);

        if (cmpxchg(&r->busy, 0U, 1U))
            continue;
        r->flags = 1;
        memcpy(r->cper, initial->cper, source->stride - sizeof(*r));
        return r;
    }
    return NULL;
}

/* WheapFillOutErrorRecord +5b9fe4 uses five Microsoft ABI arguments.
 * Only corrected packets with a registered record builder are supported.
 * A fatal report must never be acknowledged as a successful correction. */
static u32 whisky_whea_build_report(struct whisky_whea_source *source,
                                    const void *packet, bool high)
{
    struct whisky_whea_report *r = NULL;
    const struct whisky_whea_report *initial;
    struct whisky_report_builder building = { .task = current };
    void *builder = whisky_nt_whea_error_sources[source->type].configuration.callbacks[2];
    unsigned long flags;
    unsigned int depth;
    u32 status = WHISKY_NT_STATUS_INSUFFICIENT_RESOURCES;
    u32 size = source->stride;

    if (!source->records || size < 0xa8 || builder == whisky_nt_whea_default_set_error_source) {
        whisky_whea_put_report(source);
        return WHISKY_NT_STATUS_NOT_IMPLEMENTED;
    }
    if (!whisky_report_reserve(size)) {
        whisky_whea_put_report(source);
        return status;
    }
    initial = (const void *)((const u8 *)source->records +
                             (size_t)source->record_count * size);
    if (high) {
        r = whisky_report_claim_slot(source, initial);
        if (!r) {
            spin_lock_irqsave(&whisky_report_lock, flags);
            ++whisky_report_exhausted;
            spin_unlock_irqrestore(&whisky_report_lock, flags);
        }
    } else {
        r = kmemdup(initial, size, GFP_ATOMIC);
    }
    if (!r)
        goto drop;
    spin_lock_irqsave(&whisky_report_lock, flags);
    list_add(&building.link, &whisky_report_builders);
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    depth = whisky_nt_callback_enter();
    status = whisky_call_nt_extension(builder, (unsigned long)&source->descriptor,
                 (unsigned long)packet, (unsigned long)r->cper,
                 size - sizeof(*r), (unsigned long)source->context);
    whisky_nt_callback_leave(depth);
    spin_lock_irqsave(&whisky_report_lock, flags);
    list_del(&building.link);
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    if ((s32)status < 0)
        goto drop;
    if (!whisky_report_valid(r->cper, size - sizeof(*r))) {
        status = WHISKY_NT_STATUS_INVALID_PARAMETER;
        goto drop;
    }
    r->size = size;
    r->source = source;
    spin_lock_irqsave(&whisky_report_lock, flags);
    if (whisky_report_closing || atomic_read(&source->users) < 0) {
        spin_unlock_irqrestore(&whisky_report_lock, flags);
        status = WHISKY_NT_STATUS_INVALID_DEVICE_STATE;
        goto drop;
    }
    list_add_tail(&r->link, &whisky_whea_work);
    if (high) {
        ++whisky_report_high;
        if (list_is_singular(&whisky_whea_work) && !whisky_report_deferred) {
            whisky_report_deferred = true;
            irq_work_queue(&whisky_report_irq);
        }
    } else {
        whisky_report_kick();
    }
    spin_unlock_irqrestore(&whisky_report_lock, flags);
    return 0;
drop:
    whisky_report_release(source, r, size);
    return status;
}

static u32 WHISKY_NT_MS_ABI whisky_nt_WheaReportHwError(const void *packet)
{
    struct whisky_whea_source *source;
    u32 header[8], status = 0xc00000c0U;
    u8 irql = whisky_nt_KeGetCurrentIrql();

    if (!packet || copy_from_kernel_nofault(header, packet, sizeof(header)))
        return WHISKY_NT_STATUS_ACCESS_VIOLATION;
    if ((header[5] & 0xc0000000U) == 0xc0000000U)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    if (header[5] == 3)
        return 0;
    if (header[5] != 2 || in_nmi())
        return WHISKY_NT_STATUS_NOT_SUPPORTED;
    if (whisky_report_building())
        return WHISKY_NT_STATUS_INVALID_DEVICE_STATE;
    if (header[2] < 0x50 || header[2] > SZ_1M)
        return WHISKY_NT_STATUS_INVALID_PARAMETER;
    whisky_nt_xstate_suspend();
    rcu_read_lock();
    list_for_each_entry_rcu(source, &whisky_whea_table.sources, link) {
        if (READ_ONCE(source->descriptor.source_id) != header[6] ||
            !whisky_whea_get_report(source))
            continue;
        rcu_read_unlock();
        status = whisky_whea_build_report(source, packet, irql > 2);
        goto out;
    }
    rcu_read_unlock();
out:
    whisky_nt_xstate_resume();
    return status;
}
#endif
