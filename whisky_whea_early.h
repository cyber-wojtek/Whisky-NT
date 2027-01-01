/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_WHEA_EARLY_H
#define WHISKY_WHEA_EARLY_H
struct whisky_whea_header {
    u32 signature, version, length, type, owner, id, flags, data_length;
};

/* Caller serializes the byte cursor. Reserve the target's 16-byte list
 * overhead per entry without putting kernel pointers into the payload. */
struct whisky_whea_early {
    u32 used, consumed;
    u8 storage[4096];
};

static int whisky_whea_save(struct whisky_whea_early *queue, const void *source,
                            unsigned int irql)
{
    struct whisky_whea_header header;
    u8 *dest;
    u32 overhead = 16 + sizeof(header);

    if (irql >= 2)
        return -EAGAIN;
    if (!source || copy_from_kernel_nofault(&header, source, sizeof(header)))
        return -EFAULT;
    if (queue->used >= sizeof(queue->storage) - overhead ||
        header.data_length >= sizeof(queue->storage) - queue->used - overhead)
        return -ENOSPC;
    dest = queue->storage + queue->used + 16;
    if (header.data_length && copy_from_kernel_nofault(dest + sizeof(header),
            (const u8 *)source + sizeof(header), header.data_length))
        return -EFAULT;
    memcpy(dest, &header, sizeof(header));
    queue->used += overhead + header.data_length;
    return 0;
}

/* WheapEtwEnableCallback takes the head under the list lock and releases
 * the lock before calling WheaLogInternalEvent. Storage is append-only for
 * the lifetime of the provider. DeferredEventTotalBytes never rewinds. */
static inline const u8 *whisky_whea_take(struct whisky_whea_early *queue)
{
    struct whisky_whea_header header;
    const u8 *record;
    u32 remaining;

    if (queue->consumed >= queue->used || queue->used >= sizeof(queue->storage))
        return NULL;
    remaining = queue->used - queue->consumed;
    if (remaining < 16 + sizeof(header))
        return NULL;
    record = queue->storage + queue->consumed + 16;
    memcpy(&header, record, sizeof(header));
    if (header.data_length > remaining - 16 - sizeof(header))
        return NULL;
    queue->consumed += 16 + sizeof(header) + header.data_length;
    return record;
}

struct whisky_whea_routes {
    void (*etw)(void *context, const u32 fields[5], const void *record, u32 length);
    void (*power)(void *context, const void *record, u32 length);
    void (*sel)(void *context, const void *record);
    void *context;
};

/* The supplied record is owned and stable. Deferred records need not
 * begin at a naturally aligned address. */
static inline int whisky_whea_route(const struct whisky_whea_routes *routes,
                              const void *record)
{
    struct whisky_whea_header h;
    u32 fields[5];
    int result = 0;

    memcpy(&h, record, sizeof(h));
    if (h.length < sizeof(h) || h.length - sizeof(h) > h.data_length)
        return -EINVAL;
    if (h.flags & 2) {
        fields[0] = h.type;
        fields[1] = h.owner;
        fields[2] = h.id;
        fields[3] = h.flags;
        fields[4] = h.length;
        if (routes->etw)
            routes->etw(routes->context, fields, record, h.length);
        else
            result = -ENODEV;
    }
    if (h.flags & 4) {
        if (routes->power)
            routes->power(routes->context, record, h.length);
        else
            result = -ENODEV;
    }
    if (h.flags & 8) {
        if (routes->sel)
            routes->sel(routes->context, record);
        else
            result = -ENODEV;
    }
    return result;
}
#endif
