/* SPDX-License-Identifier: GPL-2.0 */
#include <assert.h>
#include <stdint.h>
#include "whisky_nt_pool_priority.h"

int main(void)
{
    const uint64_t request = 0x2000;
    const uint64_t enough_pages = 16;

    assert(whisky_nt_pool_priority_admit(0x200, 0xfe0, 0,
                                         0, 0, 0));
    assert(!whisky_nt_pool_priority_admit(0x200, 0xfe1, 0,
                                          1, 0x400000, 0x400000));
    assert(!whisky_nt_pool_priority_admit(0x200, request, 0x10,
                                          enough_pages,
                                          request + 0x7ffff, 0x80000));
    assert(whisky_nt_pool_priority_admit(0x200, request, 0x10,
                                         enough_pages,
                                         request + 0x80000, 0x3ffff));
    assert(!whisky_nt_pool_priority_admit(0x200, request, 0x10,
                                          enough_pages,
                                          request + 0x80000, 0x40000));
    assert(whisky_nt_pool_priority_admit(0x200, request, 0x10,
                                         enough_pages,
                                         request + 0xa00001, 0x40000));
    assert(whisky_nt_pool_priority_admit(0x200, 0x4001, 0x20,
                                         0, 0, 0));
    assert(whisky_nt_pool_priority_admit(0x202, 0x4001, 0,
                                         0, 0, 0));
    assert(whisky_nt_pool_priority_admit(0x200, UINT64_MAX, 0,
                                         UINT64_MAX, UINT64_MAX,
                                         UINT64_MAX));
    return 0;
}
