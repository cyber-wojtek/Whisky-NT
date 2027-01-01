/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_WORKING_SET_H
#define WHISKY_NT_WORKING_SET_H

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

/* 19045.2965: +31cea4 reads LockedEntries at MMWSL_INSTANCE+20.
 * Fields not yet needed by the working-set contract remain opaque. */
struct whisky_nt_mmwsl_instance_layout {
    u8 reserved_00[0x20];
    u64 locked_entries;
};

/* Query +23ed3c, normalization +31cea4 and initialization +338b74.
 * Page counts belong to NT MM; no host RSS or invented limits are published. */
struct whisky_nt_mmsupport_instance_layout {
    u8 reserved_00[0x10];
    struct whisky_nt_mmwsl_instance_layout *working_set_list;
    u8 reserved_18[0x58];
    u64 minimum_working_set_size;
    u64 working_set_leaf_size;
    u64 working_set_leaf_private_size;
    u8 reserved_88[0x10];
    u64 maximum_working_set_size;
    u64 peak_working_set_size;
    u8 reserved_a8[0x10];
    u32 flags;
    u32 reserved_bc;
};

struct whisky_nt_mmsupport_full_layout {
    struct whisky_nt_mmsupport_instance_layout instance;
    u8 shared[0x80];
};

static_assert(sizeof(struct whisky_nt_mmwsl_instance_layout) == 0x28, "MMWSL instance size");
static_assert(offsetof(struct whisky_nt_mmwsl_instance_layout, locked_entries) == 0x20, "MMWSL locked entries offset");
static_assert(sizeof(struct whisky_nt_mmsupport_instance_layout) == 0xc0, "MMSUPPORT instance size");
static_assert(sizeof(struct whisky_nt_mmsupport_full_layout) == 0x140, "MMSUPPORT full size");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, working_set_list) == 0x10, "MMSUPPORT working_set_list offset");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, minimum_working_set_size) == 0x70, "MMSUPPORT minimum_working_set_size offset");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, working_set_leaf_size) == 0x78, "MMSUPPORT working_set_leaf_size offset");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, working_set_leaf_private_size) == 0x80, "MMSUPPORT working_set_leaf_private_size offset");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, maximum_working_set_size) == 0x98, "MMSUPPORT maximum_working_set_size offset");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, peak_working_set_size) == 0xa0, "MMSUPPORT peak_working_set_size offset");
static_assert(offsetof(struct whisky_nt_mmsupport_instance_layout, flags) == 0xb8, "MMSUPPORT flags offset");

/* Internal page-limit validation only, matching MiCheckWsLimits
 * +31cea4 (cold blocks +473c56..+473cd6). Callers must independently
 * serialize and provide quota, resident availability, trim and publication.
 * mode bit 0 permits correction; other bits are ignored. On any error the
 * supplied page limits remain unchanged, even after an earlier correction. */
static inline u32 whisky_nt_working_set_normalize(
    const struct whisky_nt_mmsupport_instance_layout *support,
    u64 *minimum, u64 *maximum, u32 flags, u32 mode)
{
    const u64 ceiling = 0x7fffffff0ULL;
    u64 low = *minimum, high = *maximum, locked = 0x14;
    u32 status = 0;

    if (high < low) {
        if (!(mode & 1))
            return 0xc000004cU;
        high = low;
        status = 0x40000002U;
    }
    if (high > ceiling) {
        high = ceiling;
        status = 0x40000002U;
    }
    if (low > ceiling) {
        low = ceiling;
        status = 0x40000002U;
    }
    if (low < 0x14) {
        low = 0x14;
        if (high < low)
            high = low;
        status = 0x40000002U;
    }
    if (support->working_set_list)
        locked = support->working_set_list->locked_entries;
    if (high <= locked + 6) {
        if (!(mode & 1))
            return 0xc000004cU;
        high = locked + 7;
        status = 0x40000002U;
    }
    if ((flags & 4) || ((support->flags & 0x80) && !(flags & 8)) ||
        (flags & 1) || ((support->flags & 0x40) && !(flags & 2))) {
        if (high <= low + 6) {
            if (!(mode & 1))
                return 0xc000004cU;
            high = low + 7;
            status = 0x40000002U;
        }
        if ((support->flags & 7) >= 2 && high < 0x1000) {
            if (!(mode & 1))
                return 0xc000004cU;
            high = 0x1000;
            status = 0x40000002U;
        }
    }
    *minimum = low;
    *maximum = high;
    return status;
}

#endif
