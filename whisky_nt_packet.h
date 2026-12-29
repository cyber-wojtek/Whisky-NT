/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_PACKET_H
#define WHISKY_NT_PACKET_H

/* NT 19045.2965. The queue lock serializes Busy, entry membership and
 * CurrentIrp. When both locks are needed the cancel lock is always first.
 * The driver owns each IRP until the StartIo or cancel callback takes it. */
struct whisky_nt_packet_entry {
    struct list_head link;
    u32 key;
    u8 inserted;
    u8 reserved[3];
};
static_assert(sizeof(struct whisky_nt_packet_entry) == 0x18, "NT packet ABI");
static_assert(offsetof(struct whisky_nt_packet_entry, inserted) == 0x14, "NT packet ABI");
static_assert(offsetof(struct whisky_nt_device_object_layout, current_irp) == 0x20, "NT packet ABI");
static_assert(offsetof(struct whisky_nt_driver_object_layout, driver_start_io) == 0x60, "NT packet ABI");
static_assert(offsetof(struct whisky_nt_device_object_extension_layout, start_io_count) == 0x38, "NT packet ABI");
static_assert(offsetof(struct whisky_nt_device_object_extension_layout, start_io_key) == 0x3c, "NT packet ABI");

#define WHISKY_START_NEXT 0x20U
#define WHISKY_START_CANCELABLE 0x80U
#define WHISKY_START_DEFERRED 0x100U
#define WHISKY_START_NONCANCELABLE 0x200U

static struct whisky_nt_packet_entry *whisky_nt_packet_entry(void *irp)
{
    return (struct whisky_nt_packet_entry *)((u8 *)irp + 0x78);
}

/* KeInsertByKeyDeviceQueue inserts after the last equal key. A NULL
 * key selects FIFO and leaves the caller's sort key untouched. */
static bool whisky_packet_insert_locked(struct whisky_nt_device_queue *q,
    struct whisky_nt_packet_entry *entry, const u32 *key)
{
    struct list_head *before = &q->entries;
    bool queued = (u8)q->busy == 1;

    q->busy |= 1;
    if (key)
        entry->key = READ_ONCE(*key);
    if (queued) {
        if (key) {
            struct whisky_nt_packet_entry *cursor;

            list_for_each_entry(cursor, &q->entries, link) {
                if (cursor->key > entry->key) {
                    before = &cursor->link;
                    break;
                }
            }
        }
        list_add_tail(&entry->link, before);
    }
    entry->inserted = queued;
    return queued;
}

static void whisky_packet_unlink_locked(struct whisky_nt_device_queue *q,
                                        struct whisky_nt_packet_entry *entry)
{
    __list_del(entry->link.prev, entry->link.next);
    entry->inserted = 0;
    if ((unsigned long)((s64)q->busy >> 8) == (unsigned long)entry)
        q->busy &= 0xff;
}

static u8 WHISKY_NT_MS_ABI whisky_nt_KeRemoveEntryDeviceQueue(
    struct whisky_nt_device_queue *q, struct whisky_nt_packet_entry *entry)
{
    u8 old = whisky_nt_KeAcquireSpinLockRaiseToDpc(&q->lock);
    u8 inserted = entry->inserted;

    if (inserted == 1)
        whisky_packet_unlink_locked(q, entry);
    whisky_nt_KeReleaseSpinLock(&q->lock, old);
    return inserted;
}

static void whisky_packet_dispatch(struct whisky_nt_device_object_layout *device,
                                   void *irp)
{
    struct whisky_nt_driver_object_layout *driver = device->driver_object;

    whisky_packet_callback(READ_ONCE(driver->driver_start_io), device, irp, false);
}

static void WHISKY_NT_MS_ABI whisky_nt_IoStartPacket(
    struct whisky_nt_device_object_layout *device, void *irp,
    const u32 *key, void *cancel)
{
    struct whisky_nt_device_queue *q = &device->device_queue;
    struct whisky_nt_device_object_extension_layout *ext = device->device_object_extension;
    u8 old = whisky_nt_KeRaiseIrqlToDpcLevel(), cancel_level = 0;
    bool queued;

    if (cancel) {
        whisky_nt_IoAcquireCancelSpinLock(&cancel_level);
        whisky_nt_IoSetCancelRoutine(irp, cancel);
    }
    whisky_nt_KeAcquireSpinLockAtDpcLevel(&q->lock);
    queued = whisky_packet_insert_locked(q, whisky_nt_packet_entry(irp), key);
    if (!queued)
        WRITE_ONCE(device->current_irp, irp);
    whisky_nt_KeReleaseSpinLockFromDpcLevel(&q->lock);
    if (cancel && queued && READ_ONCE(*((u8 *)irp + 0x44))) {
        whisky_nt_IoSetCancelRoutine(irp, NULL);
        WRITE_ONCE(*((u8 *)irp + 0x45), cancel_level);
        /* Cancel owns the lock and may remove and free the packet. */
        whisky_packet_callback(cancel, device, irp, true);
    } else {
        if (cancel) {
            if (!queued && (READ_ONCE(ext->start_io_flags) & WHISKY_START_NONCANCELABLE))
                whisky_nt_IoSetCancelRoutine(irp, NULL);
            whisky_nt_IoReleaseCancelSpinLock(cancel_level);
        }
        if (!queued)
            whisky_packet_dispatch(device, irp);
    }
    whisky_nt_KeLowerIrql(old);
}

static void whisky_packet_next(struct whisky_nt_device_object_layout *device,
                               bool cancelable)
{
    struct whisky_nt_device_queue *q = &device->device_queue;
    struct whisky_nt_device_object_extension_layout *ext = device->device_object_extension;
    void *irp = NULL;
    u8 cancel_level = 0;

    if (cancelable)
        whisky_nt_IoAcquireCancelSpinLock(&cancel_level);
    whisky_nt_KeAcquireSpinLockAtDpcLevel(&q->lock);
    if (list_empty(&q->entries)) {
        q->busy &= ~0xffULL;
    } else {
        struct whisky_nt_packet_entry *entry =
            list_first_entry(&q->entries, struct whisky_nt_packet_entry, link);

        whisky_packet_unlink_locked(q, entry);
        irp = (u8 *)entry - 0x78;
    }
    WRITE_ONCE(device->current_irp, irp);
    whisky_nt_KeReleaseSpinLockFromDpcLevel(&q->lock);
    if (cancelable) {
        if (irp && (READ_ONCE(ext->start_io_flags) & WHISKY_START_NONCANCELABLE))
            whisky_nt_IoSetCancelRoutine(irp, NULL);
        whisky_nt_IoReleaseCancelSpinLock(cancel_level);
    }
    if (irp)
        whisky_packet_dispatch(device, irp);
}

/* IopStartNextPacketByKeyEx coalesces nested advances. Keep the owner
 * until the pending bit is consumed to avoid a lost wakeup at handoff. */
static void WHISKY_NT_MS_ABI whisky_nt_IoStartNextPacket(
    struct whisky_nt_device_object_layout *device, u8 cancelable)
{
    struct whisky_nt_device_object_extension_layout *ext = device->device_object_extension;
    struct whisky_nt_device_queue *q = &device->device_queue;
    u32 pending;

    if (!(READ_ONCE(ext->start_io_flags) & WHISKY_START_DEFERRED)) {
        whisky_packet_next(device, cancelable);
        return;
    }
    whisky_nt_KeAcquireSpinLockAtDpcLevel(&q->lock);
    if (ext->start_io_count) {
        atomic_or(WHISKY_START_NEXT | (cancelable ? WHISKY_START_CANCELABLE : 0),
                  (atomic_t *)&ext->start_io_flags);
        ext->start_io_key = 0;
        whisky_nt_KeReleaseSpinLockFromDpcLevel(&q->lock);
        return;
    }
    ext->start_io_count = 1;
    for (;;) {
        atomic_andnot(0xe0, (atomic_t *)&ext->start_io_flags);
        ext->start_io_key = 0;
        whisky_nt_KeReleaseSpinLockFromDpcLevel(&q->lock);
        whisky_packet_next(device, cancelable);
        whisky_nt_KeAcquireSpinLockAtDpcLevel(&q->lock);
        pending = READ_ONCE(ext->start_io_flags);
        if (!(pending & WHISKY_START_NEXT))
            break;
        cancelable = !!(pending & WHISKY_START_CANCELABLE);
    }
    ext->start_io_count = 0;
    whisky_nt_KeReleaseSpinLockFromDpcLevel(&q->lock);
}
#endif
