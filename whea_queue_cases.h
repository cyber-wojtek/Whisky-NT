/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_WHEA_QUEUE_CASES_H
#define WHISKY_WHEA_QUEUE_CASES_H

#include "whisky_whea_early.h"

struct example {
    struct whisky_whea_header header;
    u8 data[4];
};
struct observation {
    u32 mask, order, id;
    bool bad;
};

static void observe(void *context, u32 route, const void *record)
{
    struct observation *o = context;
    struct whisky_whea_header h;

    memcpy(&h, record, sizeof(h));
    if (h.id != o->id || ((const u8 *)record)[32] != o->id ||
        h.flags != o->mask || !(o->mask & route))
        o->bad = true;
    o->order = o->order * 10 + route;
}

static void test_etw(void *ctx, const u32 fields[5], const void *record, u32 length)
{
    struct observation *o = ctx;
    u32 expected[] = { 3, 7, o->id, o->mask, 33 };

    if (length != 33 || memcmp(fields, expected, sizeof(expected)))
        o->bad = true;
    observe(ctx, 2, record);
}

static void test_power(void *ctx, const void *record, u32 length)
{
    if (length != 33)
        ((struct observation *)ctx)->bad = true;
    observe(ctx, 4, record);
}

static void test_sel(void *ctx, const void *record)
{
    observe(ctx, 8, record);
}

static int whisky_whea_test_routes(struct whisky_whea_early *pending)
{
    static const u32 order[] = {0, 2, 4, 24, 8, 28, 48, 248};
    struct observation o = {0};
    struct whisky_whea_routes routes = {test_etw, test_power, test_sel, &o};
    struct example sample = { .header = { .length = 33, .type = 3,
                                          .owner = 7, .data_length = 1 } };
    const u8 *record;
    u32 round, i;

    for (round = 0; round < 2; ++round) {
        for (i = 0; i < 16; ++i) {
            sample.header.flags = i;
            sample.header.id = sample.data[0] = 1 + round * 16 + i;
            if (whisky_whea_save(pending, &sample, 0))
                return -EINVAL;
            sample.data[0] = 0;
        }
        for (i = 0; i < 16; ++i) {
            o = (struct observation){ .mask = i, .id = 1 + round * 16 + i };
            record = whisky_whea_take(pending);
            if (!record || whisky_whea_route(&routes, record) ||
                o.bad || o.order != order[i >> 1])
                return -EINVAL;
        }
        if (whisky_whea_take(pending) || pending->used != 49 * 16 * (round + 1))
            return -EINVAL;
    }
    sample.data[0] = sample.header.id;
    o.order = 0;
    sample.header.length = sizeof(sample.header) - 1;
    if (whisky_whea_route(&routes, &sample) != -EINVAL || o.order)
        return -EINVAL;
    sample.header.length = 34;
    if (whisky_whea_route(&routes, &sample) != -EINVAL || o.order)
        return -EINVAL;
    sample.header.length = 33;
    routes.etw = NULL;
    if (whisky_whea_route(&routes, &sample) != -ENODEV || o.order != 48 || o.bad)
        return -EINVAL;
    routes.etw = test_etw;
    routes.power = NULL;
    o.order = 0;
    if (whisky_whea_route(&routes, &sample) != -ENODEV || o.order != 28 || o.bad)
        return -EINVAL;
    routes.power = test_power;
    routes.sel = NULL;
    o.order = 0;
    if (whisky_whea_route(&routes, &sample) != -ENODEV || o.order != 24 || o.bad)
        return -EINVAL;
    return 0;
}
#endif
