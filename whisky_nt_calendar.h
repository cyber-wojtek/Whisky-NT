/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_CALENDAR_H
#define WHISKY_NT_CALENDAR_H

#include <linux/build_bug.h>
#include <linux/math64.h>
#include <linux/minmax.h>
#include <linux/overflow.h>
#include <linux/types.h>
#include <linux/unaligned.h>

struct whisky_nt_time_fields {
    s16 year;
    s16 month;
    s16 day;
    s16 hour;
    s16 minute;
    s16 second;
    s16 milliseconds;
    s16 weekday;
};

struct whisky_nt_registry_leap_second {
    u16 year;
    u16 month;
    u16 day;
    u16 hour;
    u32 flags;
};

#define WHISKY_NT_LEAP_SECOND_CAPACITY 511U
struct whisky_nt_leap_second_data {
    u8 enabled;
    u8 reserved[3];
    u32 count;
    u64 entries[WHISKY_NT_LEAP_SECOND_CAPACITY];
};

static_assert(sizeof(struct whisky_nt_time_fields) == 0x10);
static_assert(sizeof(struct whisky_nt_registry_leap_second) == 0xc);
static_assert(sizeof(struct whisky_nt_leap_second_data) == 0x1000);

static const u16 whisky_nt_calendar_month_starts[2][13] = {
    {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365},
    {0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366},
};

static bool whisky_nt_calendar_leap_year(u32 year)
{
    return !(year % 400) || (!(year % 4) && year % 100);
}

/* Exact plain converter at 0x3128e4, including the signed decomposition at
 * 0x312ad4. Negative remainders become ULONG before clock-field division. */
static void whisky_nt_calendar_plain_fields(
    s64 time, struct whisky_nt_time_fields *fields)
{
    s64 milliseconds = div_s64(time, 10000);
    s32 signed_remainder;
    u32 days = (u32)div_s64_rem(milliseconds, 86400000, &signed_remainder);
    u32 remainder = (u32)signed_remainder;
    u32 weekday = (days + 1U) % 7;
    u32 cycles_400 = days / 146097;
    u32 remaining = days % 146097;
    u32 cycles_100 = min_t(u32, remaining / 36524, 3);
    u32 cycles_4;
    u32 years;
    u32 year;
    u32 seconds = remainder / 1000;
    u32 minutes = seconds / 60;
    unsigned int month = 1;
    const u16 *starts;

    remaining -= cycles_100 * 36524;
    cycles_4 = remaining / 1461;
    remaining -= cycles_4 * 1461;
    years = min_t(u32, remaining / 365, 3);
    remaining -= years * 365;
    year = 1601 + cycles_400 * 400 + cycles_100 * 100 + cycles_4 * 4 + years;
    starts = whisky_nt_calendar_month_starts[
        whisky_nt_calendar_leap_year(year)];
    while (remaining >= starts[month])
        ++month;
    fields->year = (s16)year;
    fields->month = month;
    fields->day = remaining - starts[month - 1] + 1;
    fields->hour = minutes / 60;
    fields->minute = minutes % 60;
    fields->second = seconds % 60;
    fields->milliseconds = remainder % 1000;
    fields->weekday = weekday;
}

/* Exact 0x3125f4 validates through year 30827, leaves output untouched on
 * failure and ignores Weekday. This is the plain Registry-record converter. */
static bool whisky_nt_calendar_plain_time(
    const struct whisky_nt_time_fields *fields, s64 *time)
{
    const u16 *starts;
    u32 previous_years;
    u32 days;
    u64 milliseconds;

    if (fields->year < 1601 || fields->year > 30827 ||
        fields->month < 1 || fields->month > 12 || fields->day < 1 ||
        (u16)fields->hour > 23 || (u16)fields->minute > 59 ||
        (u16)fields->second > 59 || (u16)fields->milliseconds > 999)
        return false;
    starts = whisky_nt_calendar_month_starts[
        whisky_nt_calendar_leap_year(fields->year)];
    if (fields->day > starts[fields->month] - starts[fields->month - 1])
        return false;
    previous_years = fields->year - 1601;
    days = previous_years * 365 + previous_years / 4 -
           previous_years / 100 + previous_years / 400 +
           starts[fields->month - 1] + fields->day - 1;
    milliseconds = (u64)days * 86400000 +
                   ((fields->hour * 60U + fields->minute) * 60U +
                    fields->second) * 1000U + fields->milliseconds;
    *time = (s64)(milliseconds * 10000);
    return true;
}

/* Exact input validation at 0x7a08c8 and record parser at 0x98340c.
 * The caller publishes next only after a zero result. Codes are the target's
 * internal leap-data read results, distinct from NTSTATUS values. */
static u32 whisky_nt_calendar_parse_leaps(
    u32 type, const void *bytes, u32 length,
    const struct whisky_nt_leap_second_data *old,
    struct whisky_nt_leap_second_data *next)
{
    const u8 *records = bytes;
    u32 count = length / sizeof(struct whisky_nt_registry_leap_second);
    s64 previous = 0;
    s32 bias = 0;

    *next = *old;
    if (type != 3 || length % sizeof(struct whisky_nt_registry_leap_second))
        return 1;
    if (count > WHISKY_NT_LEAP_SECOND_CAPACITY)
        return 2;
    if (!count || count == old->count)
        return 0;
    if (count < old->count)
        return 3;
    for (u32 index = 0; index < count; ++index) {
        const u8 *record = records + index * sizeof(struct whisky_nt_registry_leap_second);
        struct whisky_nt_time_fields fields = {
            .year = (s16)get_unaligned_le16(record),
            .month = (s16)get_unaligned_le16(record + 2),
            .day = (s16)get_unaligned_le16(record + 4),
            .hour = (s16)get_unaligned_le16(record + 6),
            .minute = 59,
            .second = 59,
        };
        bool negative = get_unaligned_le32(record + 8) & 1;
        s64 base;
        s64 adjusted;
        u64 encoded;

        if (!whisky_nt_calendar_plain_time(&fields, &base))
            return 4;
        if (base <= previous)
            return 5;
        previous = base;
        if (check_add_overflow(base, (s64)bias * 10000000, &adjusted))
            return 7;
        encoded = (u64)adjusted | (negative ? (1ULL << 63) : 0);
        if (index < old->count && encoded != old->entries[index])
            return 6;
        next->entries[index] = encoded;
        bias += negative ? -1 : 1;
    }
    next->count = count;
    return 0;
}

/* Exact 0x312808/0x46f018 presents a positive inserted second as two
 * half-speed millisecond ranges in the same numbered calendar second. */
static void whisky_nt_calendar_fields(
    s64 time, const struct whisky_nt_leap_second_data *leaps,
    struct whisky_nt_time_fields *fields)
{
    s32 bias = 0;
    unsigned int half = 0;
    s64 adjusted;

    if (READ_ONCE(leaps->enabled)) {
        for (u32 index = 0; index < leaps->count; ++index) {
            u64 entry = leaps->entries[index];
            s64 start = (s64)(entry & ~(1ULL << 63));

            if (time < start)
                break;
            if (entry & (1ULL << 63))
                --bias;
            else if (time >= start + 20000000)
                ++bias;
            else
                half = time >= start + 10000000 ? 2 : 1;
        }
    }
    adjusted = (s64)((u64)time - (u64)((s64)bias * 10000000));
    if (half == 2)
        adjusted = (s64)((u64)adjusted - 10000000);
    whisky_nt_calendar_plain_fields(adjusted, fields);
    if (half)
        fields->milliseconds = fields->milliseconds / 2 + (half == 2 ? 500 : 0);
}

/* Exact inverse at 0x3124f0/0x46ef40. Values are adjusted after each
 * retained entry, so subsequent comparisons use that entry's encoded NT
 * timeline. The second removed by a negative leap has no representation. */
static bool whisky_nt_calendar_time_from_plain(
    s64 plain, const struct whisky_nt_leap_second_data *leaps, s64 *time)
{
    u64 value = (u64)plain;

    if (READ_ONCE(leaps->enabled)) {
        for (u32 index = 0; index < leaps->count; ++index) {
            u64 entry = leaps->entries[index];
            s64 start = (s64)(entry & ~(1ULL << 63));

            if ((s64)value < start)
                break;
            if ((s64)value >= start + 10000000) {
                value += entry & (1ULL << 63) ? -10000000ULL : 10000000ULL;
            } else if (entry & (1ULL << 63)) {
                return false;
            } else {
                value = value * 2 - (u64)start;
            }
        }
    }
    *time = (s64)value;
    return true;
}

#endif
