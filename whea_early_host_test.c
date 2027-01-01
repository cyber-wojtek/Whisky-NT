// SPDX-License-Identifier: GPL-2.0
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
static unsigned reads, fail;
static int copy_from_kernel_nofault(void *out, const void *in, size_t size)
{
    if (++reads == fail)
        return 1;
    memcpy(out, in, size);
    return 0;
}
#include "whea_queue_cases.h"
int main(void)
{
    struct whisky_whea_early q = {0};
    struct { struct whisky_whea_header h; u8 data[4096]; } r = {0};
    _Static_assert(sizeof(r.h) == 32, "WHEA header");
    assert(whisky_whea_save(&q, NULL, 2) == -EAGAIN && !reads);
    assert(whisky_whea_save(&q, NULL, 0) == -EFAULT);
    r.h.data_length = 3;
    r.h.length = 35;
    r.h.flags = 14;
    memcpy(r.data, "abc", 3);
    fail = 2;
    assert(whisky_whea_save(&q, &r, 1) == -EFAULT && !q.used);
    assert(!whisky_whea_save(&q, &r, 0) && q.used == 51);
    assert(!memcmp(q.storage + 16, &r, 35));
    r.data[0] = 0;
    assert(q.storage[48] == 'a');
    r.h.data_length = UINT32_MAX;
    assert(whisky_whea_save(&q, &r, 0) == -ENOSPC);
    r.h.data_length = 4096 - 51 - 48;
    assert(whisky_whea_save(&q, &r, 0) == -ENOSPC && q.used == 51);
    --r.h.data_length;
    r.h.length = 32 + r.h.data_length;
    assert(!whisky_whea_save(&q, &r, 1) && q.used == 4095);
    assert(!memcmp(q.storage + 67, &r, r.h.length));
    r.h.data_length = 0;
    assert(whisky_whea_save(&q, &r, 0) == -ENOSPC);
    assert(whisky_whea_take(&q) == q.storage + 16);
    assert(whisky_whea_take(&q) == q.storage + 67);
    assert(q.consumed == 4095 && !whisky_whea_take(&q));
    assert(whisky_whea_save(&q, &r, 0) == -ENOSPC && q.used == 4095);
    puts("WHEA early ownership, fault rollback, IRQL and strict capacity PASS");

    memset(&q, 0, sizeof(q));
    assert(whisky_whea_test_routes(&q) == 0);
    puts("WHEA FIFO drains, routing order, lengths and missing destination PASS");
}
