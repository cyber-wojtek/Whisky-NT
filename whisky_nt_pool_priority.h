/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_POOL_PRIORITY_H
#define WHISKY_NT_POOL_PRIORITY_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 whisky_pool_u32;
typedef u64 whisky_pool_u64;
#else
#include <stdbool.h>
#include <stdint.h>
typedef uint32_t whisky_pool_u32;
typedef uint64_t whisky_pool_u64;
#endif

/* Admission conditions recovered from ntoskrnl 10.0.19041.2965. */
static inline bool whisky_nt_pool_priority_admit(
    whisky_pool_u32 pool_type, whisky_pool_u64 size, whisky_pool_u32 priority,
    whisky_pool_u64 available_pages, whisky_pool_u64 available_bytes,
    whisky_pool_u64 pool_headroom_bytes)
{
    whisky_pool_u64 required_pages;
    whisky_pool_u64 reserve_bytes;

    if (priority == 0x20 || (pool_type & 0x2) || size < 0xfe1)
        return true;

    required_pages = (size >> 12) + ((size & 0xfff) != 0);
    if (available_pages < required_pages)
        return false;

    reserve_bytes = priority == 0x10 ? 0x80000 : 0x200000;
    if (size + reserve_bytes > available_bytes)
        return false;

    return size + 0xa00000 < available_bytes ||
           pool_headroom_bytes < 0x40000;
}

#endif
