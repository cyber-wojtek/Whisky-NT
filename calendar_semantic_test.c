/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>

struct time_fields {
    int16_t year, month, day, hour, minute, second, milliseconds, weekday;
};
struct unicode_string {
    uint16_t length, maximum_length;
    uint32_t reserved;
    const uint16_t *buffer;
};
struct object_attributes {
    uint32_t length, reserved;
    void *root;
    struct unicode_string *name;
    uint32_t attributes, reserved2;
    void *security_descriptor;
    void *security_qos;
};
struct leap_record {
    uint16_t year, month, day, hour;
    uint32_t flags;
};
struct partial_value {
    uint32_t title_index, type, data_length;
    struct leap_record records[511];
};
struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t parameter_count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};
_Static_assert(sizeof(struct time_fields) == 16, "TIME_FIELDS");
_Static_assert(sizeof(struct object_attributes) == 48, "OBJECT_ATTRIBUTES");
_Static_assert(sizeof(struct leap_record) == 12, "Registry leap record");

__declspec(dllimport) void RtlTimeToTimeFields(const int64_t *,
                                               struct time_fields *);
__declspec(dllimport) uint8_t RtlTimeFieldsToTime(const struct time_fields *,
                                                  int64_t *);
__declspec(dllimport) int32_t ZwOpenKey(void **, uint32_t,
                                        const struct object_attributes *);
__declspec(dllimport) int32_t ZwQueryValueKey(void *,
                                              const struct unicode_string *,
                                              uint32_t, void *, uint32_t,
                                              uint32_t *);
__declspec(dllimport) int32_t ZwSetValueKey(void *,
                                            const struct unicode_string *,
                                            uint32_t, uint32_t, const void *,
                                            uint32_t);
__declspec(dllimport) int32_t ZwDeleteValueKey(void *,
                                               const struct unicode_string *);
__declspec(dllimport) int32_t ZwDeleteKey(void *);
__declspec(dllimport) int32_t ZwClose(void *);
__declspec(dllimport) int32_t KeDelayExecutionThread(uint8_t, uint8_t,
                                                     const int64_t *);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) void KeLowerIrql(uint8_t);

static struct partial_value original;
static struct leap_record records[512];
static struct leap_record invalid_records[512];
static struct unicode_string enabled_name = {14, 16, 0, u"Enabled"};
static struct unicode_string leaps_name = {22, 24, 0, u"LeapSeconds"};
static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_pointer)(void *) = unload;
static volatile unsigned fault_calls;
static volatile unsigned expected_write;

static int access_filter(struct exception_pointers *pointers)
{
    const struct exception_record *record = pointers->record;

    if (record->code != 0xc0000005U || record->flags ||
        record->parameter_count != 2 ||
        record->information[0] != expected_write ||
        record->information[1] != 1 || !record->address)
        return 0;
    ++fault_calls;
    return 1;
}

static int access_faults(void)
{
    struct time_fields output;
    struct time_fields valid = {1601, 1, 1, 0, 0, 0, 0, -12345};
    int16_t *words = (int16_t *)&output;
    int64_t time = 0;

    for (unsigned index = 0; index < 8; ++index)
        words[index] = 0x5a5a;
    expected_write = 0;
    __try {
        RtlTimeToTimeFields((const int64_t *)(uintptr_t)1, &output);
    } __except (access_filter(_exception_info())) {
    }
    for (unsigned index = 0; index < 8; ++index)
        if (words[index] != 0x5a5a)
            return 1;
    expected_write = 1;
    __try {
        RtlTimeToTimeFields(&time, (struct time_fields *)(uintptr_t)1);
    } __except (access_filter(_exception_info())) {
    }
    expected_write = 0;
    __try {
        RtlTimeFieldsToTime((const struct time_fields *)(uintptr_t)1, &time);
    } __except (access_filter(_exception_info())) {
    }
    expected_write = 1;
    __try {
        RtlTimeFieldsToTime(&valid, (int64_t *)(uintptr_t)1);
    } __except (access_filter(_exception_info())) {
    }
    return fault_calls != 4;
}

static int same_fields(const struct time_fields *left,
                       const struct time_fields *right)
{
    const int16_t *a = (const int16_t *)left;
    const int16_t *b = (const int16_t *)right;

    for (unsigned field = 0; field < 8; ++field)
        if (a[field] != b[field])
            return 0;
    return 1;
}

static int wait_fields(int64_t time, const struct time_fields *expected)
{
    const int64_t delay = -10000;
    struct time_fields actual;

    for (unsigned attempt = 0; attempt < 2000; ++attempt) {
        RtlTimeToTimeFields(&time, &actual);
        if (same_fields(&actual, expected))
            return 0;
        if (KeDelayExecutionThread(0, 0, &delay) < 0)
            break;
    }
    return 1;
}

static uint32_t days_to_year(unsigned year)
{
    unsigned years = year - 1601;
    return years * 365 + years / 4 - years / 100 + years / 400;
}

static struct time_fields year_end(unsigned year)
{
    struct time_fields result = {
        (int16_t)year,
        12,
        31,
        23,
        59,
        59,
        0,
        (int16_t)((days_to_year(year + 1)) % 7),
    };
    return result;
}

static struct time_fields year_start(unsigned year)
{
    struct time_fields result = {
        (int16_t)year,
        1,
        1,
        0,
        0,
        0,
        0,
        (int16_t)((days_to_year(year) + 1) % 7),
    };
    return result;
}

static int plain_cases(void)
{
    static const struct {
        int64_t time;
        struct time_fields expected;
    } cases[] = {
        {0, {1601, 1, 1, 0, 0, 0, 0, 1}},
        {-1, {1601, 1, 1, 0, 0, 0, 0, 1}},
        {-10000, {1601, 1, 1, 1193, 2, 47, 295, 1}},
        {116444736000000000LL, {1970, 1, 1, 0, 0, 0, 0, 4}},
        {125962560000000000LL, {2000, 2, 29, 0, 0, 0, 0, 2}},
    };
    struct time_fields actual;

    for (unsigned index = 0; index < sizeof(cases) / sizeof(cases[0]);
         ++index) {
        RtlTimeToTimeFields(&cases[index].time, &actual);
        if (!same_fields(&actual, &cases[index].expected))
            return (int)index + 1;
    }
    return 0;
}

static int inverse_validation(void)
{
    static const struct time_fields invalid[] = {
        {1600, 1, 1, 0, 0, 0, 0, 0},  {30828, 1, 1, 0, 0, 0, 0, 0},
        {2026, 0, 1, 0, 0, 0, 0, 0},  {2026, 13, 1, 0, 0, 0, 0, 0},
        {2026, 2, 29, 0, 0, 0, 0, 0}, {2100, 2, 29, 0, 0, 0, 0, 0},
        {2026, 1, 0, 0, 0, 0, 0, 0},  {2026, 1, 1, -1, 0, 0, 0, 0},
        {2026, 1, 1, 24, 0, 0, 0, 0}, {2026, 1, 1, 0, 60, 0, 0, 0},
        {2026, 1, 1, 0, 0, 60, 0, 0}, {2026, 1, 1, 0, 0, 0, 1000, 0},
    };
    struct time_fields valid = {1601, 1, 1, 0, 0, 0, 0, -12345};
    int64_t time = -1;

    if (!RtlTimeFieldsToTime(&valid, &time) || time)
        return 1;
    for (unsigned index = 0; index < sizeof(invalid) / sizeof(invalid[0]);
         ++index) {
        time = 0x123456789abcdefLL;
        if (RtlTimeFieldsToTime(&invalid[index], &time) ||
            time != 0x123456789abcdefLL ||
            RtlTimeFieldsToTime(&invalid[index], (int64_t *)(uintptr_t)1))
            return 2;
    }
    return 0;
}

static int set_enabled(void *key, uint32_t value)
{
    return ZwSetValueKey(key, &enabled_name, 0, 4, &value, sizeof(value)) < 0;
}

static int retain_table(void *key, uint32_t type, const void *data,
                        uint32_t length, int64_t probe,
                        const struct time_fields *plain,
                        const struct time_fields *mapped, int64_t negative_time,
                        const struct time_fields *after_negative)
{
    struct time_fields actual;

    if (ZwSetValueKey(key, &leaps_name, 0, type, data, length) < 0 ||
        set_enabled(key, 0) || wait_fields(probe, plain) ||
        set_enabled(key, 1) || wait_fields(probe, mapped))
        return 1;
    RtlTimeToTimeFields(&negative_time, &actual);
    return !same_fields(&actual, after_negative);
}

int32_t DriverEntry(void *driver, void *registry)
{
    static const uint16_t path[] = u"\\Registry\\Machine\\System\\CurrentContro"
                                   u"lSet\\Control\\LeapSecondInformation";
    struct unicode_string name = {sizeof(path) - 2, sizeof(path), 0, path};
    struct object_attributes attributes = {48, 0, 0, &name, 0x240, 0, 0, 0};
    void *key = 0;
    uint32_t returned, count = 0;
    int32_t status;
    int bias = 0;
    unsigned year = 2100;
    int64_t first, negative, probe;
    struct time_fields plain, mapped, after_negative, actual;
    uint32_t length;

    (void)registry;
    status = ZwOpenKey(&key, 0x30003, &attributes);
    if (status < 0)
        return status;
    status = ZwQueryValueKey(key, &leaps_name, 2, &original, sizeof(original),
                             &returned);
    if (status >= 0) {
        if (original.type != 3 || original.data_length % 12 ||
            original.data_length / 12 > 508) {
            status = (int32_t)0xe0011001U;
            goto close;
        }
        count = original.data_length / 12;
        for (unsigned index = 0; index < count; ++index) {
            records[index] = original.records[index];
            bias += records[index].flags & 1 ? -1 : 1;
            if (year <= records[index].year)
                year = records[index].year + 1;
        }
    } else if ((uint32_t)status != 0xc0000034U) {
        goto close;
    }
    if (year > 30825) {
        status = (int32_t)0xe0011002U;
        goto close;
    }
    first = ((int64_t)days_to_year(year + 1) * 86400 - 1 + bias) * 10000000;
    negative = ((int64_t)days_to_year(year + 2) * 86400 + bias) * 10000000;
    probe = first + 15000000;
    plain = bias >= 0 ? year_start(year + 1) : year_end(year);
    {
        unsigned seconds =
            bias >= 0 ? (unsigned)bias : (unsigned)(86400 + bias);
        plain.hour = seconds / 3600;
        plain.minute = seconds / 60 % 60;
        plain.second = seconds % 60;
        plain.milliseconds = 500;
    }
    mapped = year_end(year);
    mapped.milliseconds = 750;
    after_negative = year_start(year + 2);
    if (set_enabled(key, 0) || wait_fields(probe, &plain) || plain_cases() ||
        inverse_validation() || access_faults()) {
        status = (int32_t)0xe0011010U;
        goto close;
    }
    records[count++] = (struct leap_record){year, 12, 31, 23, 0xfffffffeU};
    records[count++] = (struct leap_record){year + 1, 12, 31, 23, 0xdead0001U};
    length = count * 12;
    if (ZwSetValueKey(key, &leaps_name, 0, 3, records, length) < 0 ||
        set_enabled(key, 1) || wait_fields(probe, &mapped)) {
        status = (int32_t)0xe0011020U;
        goto close;
    }
    for (unsigned phase = 0; phase < 4; ++phase) {
        const int64_t offsets[] = {0, 9990000, 10000000, 19990000};
        const int16_t milliseconds[] = {0, 499, 500, 999};
        struct time_fields expected = year_end(year);
        int64_t time = first + offsets[phase];
        expected.milliseconds = milliseconds[phase];
        RtlTimeToTimeFields(&time, &actual);
        if (!same_fields(&actual, &expected)) {
            status = (int32_t)(0xe0011030U + phase);
            goto close;
        }
        if (!RtlTimeFieldsToTime(&expected, &time) ||
            time != first + (int64_t)milliseconds[phase] * 20000) {
            status = (int32_t)(0xe0011038U + phase);
            goto close;
        }
    }
    RtlTimeToTimeFields(&negative, &actual);
    if (!same_fields(&actual, &after_negative)) {
        status = (int32_t)0xe0011040U;
        goto close;
    }
    {
        struct time_fields missing_second = year_end(year + 1);
        int64_t untouched = 0x123456789abcdefLL;

        if (RtlTimeFieldsToTime(&missing_second, &untouched) ||
            untouched != 0x123456789abcdefLL ||
            RtlTimeFieldsToTime(&missing_second, (int64_t *)(uintptr_t)1)) {
            status = (int32_t)0xe0011041U;
            goto close;
        }
    }
    for (unsigned iteration = 0; iteration < 100; ++iteration) {
        if (set_enabled(key, iteration & 1)) {
            status = (int32_t)0xe0011050U;
            goto close;
        }
        for (unsigned read = 0; read < 20; ++read) {
            uint8_t previous = KfRaiseIrql(read & 1 ? 2 : 0);
            RtlTimeToTimeFields(&probe, &actual);
            KeLowerIrql(previous);
            if (!same_fields(&actual, &plain) &&
                !same_fields(&actual, &mapped)) {
                status = (int32_t)0xe0011051U;
                goto close;
            }
        }
    }
    for (unsigned index = 0; index < count; ++index)
        invalid_records[index] = records[index];
    invalid_records[0].month = 0;
    if (retain_table(key, 3, invalid_records, length, probe, &plain, &mapped,
                     negative, &after_negative) ||
        retain_table(key, 3, records, length - 12, probe, &plain, &mapped,
                     negative, &after_negative) ||
        retain_table(key, 3, 0, 0, probe, &plain, &mapped, negative,
                     &after_negative) ||
        retain_table(key, 4, records, length, probe, &plain, &mapped, negative,
                     &after_negative)) {
        status = (int32_t)0xe0011060U;
        goto close;
    }
    for (unsigned index = 0; index < count; ++index)
        invalid_records[index] = records[index];
    invalid_records[count] = records[count - 1];
    if (retain_table(key, 3, invalid_records, length + 12, probe, &plain,
                     &mapped, negative, &after_negative)) {
        status = (int32_t)0xe0011061U;
        goto close;
    }
    invalid_records[count] = (struct leap_record){year + 2, 12, 31, 23, 0};
    invalid_records[0].flags ^= 1;
    if (retain_table(key, 3, invalid_records, length + 12, probe, &plain,
                     &mapped, negative, &after_negative)) {
        status = (int32_t)0xe0011062U;
        goto close;
    }
    if (set_enabled(key, 0) || wait_fields(probe, &plain) ||
        ZwDeleteValueKey(key, &enabled_name) < 0 ||
        wait_fields(probe, &mapped)) {
        status = (int32_t)0xe0011070U;
        goto close;
    }
    if (set_enabled(key, 0) || wait_fields(probe, &plain) ||
        ZwDeleteKey(key) < 0) {
        status = (int32_t)0xe0011071U;
        goto close;
    }
    {
        int64_t delay = -500000;
        KeDelayExecutionThread(0, 0, &delay);
    }
    RtlTimeToTimeFields(&probe, &actual);
    if (!same_fields(&actual, &plain)) {
        status = (int32_t)0xe0011072U;
        goto close;
    }
    status = 0;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload_pointer;
close:
    ZwClose(key);
    return status;
}
