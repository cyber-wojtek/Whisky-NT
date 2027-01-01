// SPDX-License-Identifier: GPL-2.0
#ifndef WHISKY_ETW_CAPTURE_H
#define WHISKY_ETW_CAPTURE_H
/* The caller supplies a no-fault reader and nonblocking allocator.
 * Neither descriptors nor caller payload addresses escape this call. */
struct whisky_etw_data {
    u64 address;
    u32 size;
    u32 reserved;
};

struct whisky_etw_record {
    u8 provider[16], descriptor[16], activity[16], related[16];
    u32 supplied, count, length;
    u8 bytes[];
};

/* Emit one header even for an empty record. The sink consumes each
 * fragment synchronously while the original allocation remains live. */
static void whisky_etw_emit(const struct whisky_etw_record *event)
{
    u64 sequence = whisky_etw_next_sequence();
    u32 offset = 0;

    do {
        u32 length = event->length - offset;

        if (length > 1024)
            length = 1024;
        whisky_etw_fragment(sequence, event, offset, length);
        offset += length;
    } while (offset < event->length);
}

static u32 whisky_etw_capture(const u8 provider[16], const void *descriptor,
                              const void *activity, const void *related,
                              u32 count, const void *data)
{
    struct whisky_etw_data *items = NULL;
    struct whisky_etw_record *event;
    u32 i, length = 0, status = 0xc0000005U;

    if (count > 128 || !descriptor)
        return 0xc000000dU;
    if (count) {
        items = whisky_etw_alloc(count * sizeof(*items));
        if (!items)
            return 0xc000009aU;
        if (whisky_etw_read(items, data, count * sizeof(*items)))
            goto out;
    }
    for (i = 0; i < count; ++i) {
        if (items[i].size > 0xffffU - length) {
            status = 0xc0000095U;
            goto out;
        }
        length += items[i].size;
    }
    event = whisky_etw_alloc(sizeof(*event) + length);
    if (!event) {
        status = 0xc000009aU;
        goto out;
    }
    memset(event, 0, sizeof(*event));
    memcpy(event->provider, provider, 16);
    event->count = count;
    event->supplied = (activity ? 1U : 0U) | (related ? 2U : 0U);
    if (whisky_etw_read(event->descriptor, descriptor, 16) ||
        (activity && whisky_etw_read(event->activity, activity, 16)) ||
        (related && whisky_etw_read(event->related, related, 16)))
        goto release;
    for (i = 0; i < count; ++i) {
        if (!items[i].size)
            continue;
        if (whisky_etw_read(event->bytes + event->length,
                            (const void *)(unsigned long)items[i].address,
                            items[i].size))
            goto release;
        event->length += items[i].size;
    }
    whisky_etw_emit(event);
    status = 0;
release:
    whisky_etw_free(event);
out:
    whisky_etw_free(items);
    return status;
}
#endif
