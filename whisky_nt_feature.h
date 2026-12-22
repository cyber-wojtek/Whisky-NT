/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_FEATURE_H
#define WHISKY_NT_FEATURE_H

/* Windows 10 19041.2965, corroborated by winload 19041.2965 validators. */
struct whisky_feature_configuration {
    unsigned int feature_id;
    unsigned int flags;
    unsigned int variant_payload;
};

struct whisky_feature_subscription {
    unsigned int feature_id;
    unsigned short reporting_kind;
    unsigned short reporting_options;
    unsigned long long reporting_target;
};

_Static_assert(sizeof(struct whisky_feature_configuration) == 12, "feature configuration ABI");
_Static_assert(sizeof(struct whisky_feature_subscription) == 16, "feature subscription ABI");

struct whisky_feature_buffer {
    const void *data;
    unsigned long long size;
};

static unsigned int whisky_feature_decode_id(unsigned int encoded)
{
    unsigned int rotated = encoded ^ 0x833ea8ffU;

    rotated = (rotated >> 1) | (rotated << 31);
    return __builtin_bswap32(rotated ^ 0x8fb23d4fU) ^ 0x74161a4eU;
}

static int whisky_feature_configuration_compare(const void *left,
                                                  const void *right)
{
    const struct whisky_feature_configuration *a = left;
    const struct whisky_feature_configuration *b = right;

    if (a->feature_id != b->feature_id)
        return a->feature_id > b->feature_id ? 1 : -1;
    return (int)(b->flags & 15) - (int)(a->flags & 15);
}

static unsigned int whisky_feature_buffer_count(const void *data)
{
    unsigned int count;

    __builtin_memcpy(&count, data, sizeof(count));
    return count;
}

static unsigned int whisky_feature_validate_buffer(const void *data,
    unsigned long long size, int subscriptions)
{
    unsigned int count, stride = subscriptions ? 16 : 12;
    struct whisky_feature_configuration previous = {0}, entry;
    struct whisky_feature_subscription previous_subscription = {0}, subscription;

    if (!data)
        return size ? 0xc000000dU : 0;
    if (((unsigned long)data & 3) || size < 4)
        return 0xc000000dU;
    count = whisky_feature_buffer_count(data);
    if (4ULL + (unsigned long long)count * stride > size)
        return 0xc000000dU;
    for (unsigned int i = 0; i < count; ++i) {
        const unsigned char *record = (const unsigned char *)data + 4 +
                                      (unsigned long long)i * stride;

        if (subscriptions) {
            int order = 0;

            __builtin_memcpy(&subscription, record, sizeof(subscription));
            if (i) {
                if (previous_subscription.feature_id != subscription.feature_id)
                    order = previous_subscription.feature_id < subscription.feature_id ? -1 : 1;
                else if (previous_subscription.reporting_kind != subscription.reporting_kind)
                    order = previous_subscription.reporting_kind < subscription.reporting_kind ? -1 : 1;
                else if ((unsigned int)previous_subscription.reporting_target !=
                         (unsigned int)subscription.reporting_target)
                    order = (unsigned int)previous_subscription.reporting_target <
                            (unsigned int)subscription.reporting_target ? -1 : 1;
                else if ((previous_subscription.reporting_target >> 32) !=
                         (subscription.reporting_target >> 32))
                    order = (previous_subscription.reporting_target >> 32) <
                            (subscription.reporting_target >> 32) ? -1 : 1;
                if (order >= 0)
                    return 0xc000000dU;
            }
            previous_subscription = subscription;
        } else {
            __builtin_memcpy(&entry, record, sizeof(entry));
            if ((entry.flags & 0x30) == 0x30 ||
                (i && whisky_feature_configuration_compare(&previous, &entry) >= 0))
                return 0xc000000dU;
            previous = entry;
        }
    }
    return 0;
}

static const void *whisky_feature_find(const struct whisky_feature_buffer *buffer,
                                      unsigned int id, unsigned int stride)
{
    unsigned int first = 0, limit;

    if (!buffer->data)
        return 0;
    limit = whisky_feature_buffer_count(buffer->data);
    while (first < limit) {
        unsigned int middle = first + (limit - first) / 2;
        const unsigned char *entry = (const unsigned char *)buffer->data + 4 +
                                     (unsigned long long)middle * stride;

        if (whisky_feature_buffer_count(entry) < id)
            first = middle + 1;
        else
            limit = middle;
    }
    if (first < whisky_feature_buffer_count(buffer->data)) {
        const unsigned char *entry = (const unsigned char *)buffer->data + 4 +
                                     (unsigned long long)first * stride;

        if (whisky_feature_buffer_count(entry) == id)
            return entry;
    }
    return 0;
}

static unsigned int whisky_feature_query(const struct whisky_feature_buffer buffers[3],
    unsigned int id, unsigned int type, struct whisky_feature_configuration *output)
{
    const void *entry;
    int subscribed;

    if (type >= 2)
        return 0xc000000dU;
    if (!buffers[0].data && !buffers[1].data && !buffers[2].data)
        return 0x80000022U;
    entry = whisky_feature_find(&buffers[type], id, 12);
    if (entry)
        __builtin_memcpy(output, entry, sizeof(*output));
    else {
        output->feature_id = id;
        output->flags = 0;
        output->variant_payload = 0;
    }
    subscribed = whisky_feature_find(&buffers[2], id, 16) != 0;
    output->flags = (output->flags & ~0x80U) | (subscribed ? 0x80 : 0);
    if (entry)
        return 0;
    return subscribed ? 0x117U : 0xc0000225U;
}
#endif
