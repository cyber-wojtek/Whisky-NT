/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>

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
    void *security_descriptor, *security_qos;
};
struct time_fields {
    int16_t year, month, day, hour, minute, second, milliseconds, weekday;
};
struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};
_Static_assert(sizeof(struct unicode_string) == 16, "UNICODE_STRING");
_Static_assert(sizeof(struct object_attributes) == 48, "OBJECT_ATTRIBUTES");
_Static_assert(sizeof(struct time_fields) == 16, "TIME_FIELDS");
_Static_assert(sizeof(struct exception_record) == 152, "EXCEPTION_RECORD64");

__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void *MmGetSystemRoutineAddress(const struct unicode_string *);
__declspec(dllimport) int32_t NtQuerySystemInformation(uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) int32_t ZwQuerySystemInformation(uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) int32_t ZwCreateKey(void **, uint32_t, const struct object_attributes *, uint32_t, const struct unicode_string *, uint32_t, uint32_t *);
__declspec(dllimport) int32_t ZwSetValueKey(void *, const struct unicode_string *, uint32_t, uint32_t, const void *, uint32_t);
__declspec(dllimport) int32_t ZwQueryValueKey(void *, const struct unicode_string *, uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) int32_t RtlWriteRegistryValue(uint32_t, const uint16_t *, const uint16_t *, uint32_t, const void *, uint32_t);
__declspec(dllimport) int32_t ZwDeleteKey(void *);
__declspec(dllimport) int32_t ZwClose(void *);
__declspec(dllimport) int32_t CmRegisterCallbackEx(void *, const struct unicode_string *, void *, void *, uint64_t *, void *);
__declspec(dllimport) int32_t CmUnRegisterCallback(uint64_t);
__declspec(dllimport) void RtlTimeToTimeFields(const int64_t *, struct time_fields *);
__declspec(dllimport) int32_t KeDelayExecutionThread(uint8_t, uint8_t, const int64_t *);

typedef int32_t (*set_value_routine)(void *, const struct unicode_string *, uint32_t, uint32_t, const void *, uint32_t);
typedef void (*calendar_routine)(const int64_t *, struct time_fields *);
static calendar_routine volatile convert;
static volatile unsigned pre_calls, post_calls, faults, filter_depth;
static volatile unsigned observed_mode;
static volatile int32_t nested_status;
static volatile unsigned char *mode_pointer;
static struct unicode_string calendar_name = {38, 40, 0, u"RtlTimeToTimeFields"};
static struct unicode_string value_name = {8, 10, 0, u"Mode"};
static void *callback_key;
static set_value_routine dynamic_set;

static int32_t observe(void *context, void *notification, void *argument)
{
    if (context != (void *)(uintptr_t)0x1937 || !argument)
        return (int32_t)0xc000000d;
    if ((uintptr_t)notification == 1 || (uintptr_t)notification == 16) {
        uint64_t output[2];
        uint32_t value = 0x1739;
        int64_t delay = -10000;

        observed_mode |= *mode_pointer;
        nested_status |= NtQuerySystemInformation(0xa5, output, sizeof(output), NULL);
        /* A nested Zw service restores the callback's deliberately supplied
         * mode. The active CM callback is excluded from its own recursion. */
        *mode_pointer = 1;
        nested_status |= dynamic_set(callback_key, &value_name, 0, 4,
                                     &value, sizeof(value));
        if (*mode_pointer != 1)
            observed_mode |= 2;
        *mode_pointer = 0;
        nested_status |= KeDelayExecutionThread(0, 0, &delay);
        observed_mode |= *mode_pointer;
        if ((uintptr_t)notification == 1)
            ++pre_calls;
        else
            ++post_calls;
    }
    return 0;
}

static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_pointer)(void *) = unload;

static int fault_filter(struct exception_pointers *p)
{
    const struct exception_record *record = p->record;

    if (record->code != 0xc0000005 || record->flags || record->count != 2 ||
        record->information[0] != 1 || record->information[1] != 1 ||
        !record->address || *mode_pointer != 1)
        return 0;
    ++faults;
    if (filter_depth < 3) {
        int64_t time = 0;

        ++filter_depth;
        __try {
            convert(&time, (struct time_fields *)(uintptr_t)1);
        } __except(fault_filter(_exception_info())) {
        }
        --filter_depth;
    }
    return 1;
}

static int verify_runtime_calls(void)
{
    struct time_fields fields;
    struct unicode_string wrong_case = {38, 40, 0, u"rtlTimeToTimeFields"};
    struct unicode_string missing = {14, 16, 0, u"NoSuchX"};
    struct unicode_string terminated = {46, 48, 0, u"RtlTimeToTimeFields\0tail"};
    struct unicode_string malformed = {1, 2, 0, u"R"};
    int64_t time = 0;
    unsigned char original = *mode_pointer;

    if (!convert || convert != MmGetSystemRoutineAddress(&calendar_name))
        return (int32_t)0xe0190111;
    if (MmGetSystemRoutineAddress(&wrong_case))
        return (int32_t)0xe0190112;
    if (MmGetSystemRoutineAddress(&missing))
        return (int32_t)0xe0190113;
    if (MmGetSystemRoutineAddress(&malformed))
        return (int32_t)0xe0190114;
    if (MmGetSystemRoutineAddress(&terminated) != convert)
        return (int32_t)0xe0190115;
    convert(&time, &fields);
    if (fields.year != 1601 || fields.month != 1 || fields.day != 1 ||
        fields.hour || fields.minute || fields.second || fields.milliseconds ||
        fields.weekday != 1)
        return (int32_t)0xe0190116;
    *mode_pointer = 1;
    __try {
        RtlTimeToTimeFields(&time, (struct time_fields *)(uintptr_t)1);
    } __except(fault_filter(_exception_info())) {
    }
    for (unsigned index = 0; index < 280; ++index) {
        __try {
            convert(&time, (struct time_fields *)(uintptr_t)1);
        } __except(fault_filter(_exception_info())) {
        }
        if (*mode_pointer != 1) {
            *mode_pointer = original;
            return (int32_t)0xe0190117;
        }
    }
    *mode_pointer = original;
    return faults == 281 * 4 ? 0 : (int32_t)0xe0190118;
}

int32_t DriverEntry(void *driver, struct unicode_string *path)
{
    struct unicode_string key_name = {
        sizeof(u"\\Registry\\Machine\\WhiskyServiceContext") - 2,
        sizeof(u"\\Registry\\Machine\\WhiskyServiceContext"), 0,
        u"\\Registry\\Machine\\WhiskyServiceContext"
    };
    struct unicode_string altitude = {
        sizeof(u"392719.1937") - 2, sizeof(u"392719.1937"), 0, u"392719.1937"
    };
    struct object_attributes attributes = {
        sizeof(attributes), 0, NULL, &key_name, 0x240, 0, NULL, NULL
    };
    uint64_t cookie = 0;
    uint32_t value = 0x7193;
    int32_t status;

    (void)path;
    *(void **)((unsigned char *)driver + 0x68) = unload_pointer;
    mode_pointer = (unsigned char *)KeGetCurrentThread() + 0x232;
    unsigned char original = *mode_pointer;
    convert = MmGetSystemRoutineAddress(&calendar_name);
    if (!convert)
        return (int32_t)0xe0190101;
    status = ZwCreateKey(&callback_key, 0x10003, &attributes, 0, NULL, 1, NULL);
    if (status < 0)
        return (int32_t)0xe0190002;
#if defined(WHISKY_TEST_PUBLISH_GATEWAY)
    uint64_t pointer = (uintptr_t)convert;

    status = ZwSetValueKey(callback_key, &value_name, 0, 11,
                           &pointer, sizeof(pointer));
    ZwClose(callback_key);
    return status;
#elif defined(WHISKY_TEST_CONSUME_GATEWAY)
    /* KeyValuePartialInformationAlign64 has its data at offset eight. */
    struct { uint32_t type, length; uint64_t pointer; } saved;
    uint32_t required;

    status = ZwQueryValueKey(callback_key, &value_name, 4, &saved,
                             sizeof(saved), &required);
    if (!status && (saved.type != 11 || saved.length != 8 ||
                   saved.pointer != (uintptr_t)convert))
        status = (int32_t)0xe0190201;
    if (!status)
        status = (int32_t)verify_runtime_calls();
#else
    struct unicode_string setter_name = {26, 28, 0, u"ZwSetValueKey"};
    uint64_t output[2];

    dynamic_set = MmGetSystemRoutineAddress(&setter_name);
    if (!dynamic_set) {
        status = (int32_t)0xe0190001;
        goto cleanup;
    }
    status = CmRegisterCallbackEx(observe, &altitude, driver,
                                  (void *)(uintptr_t)0x1937, &cookie, NULL);
    if (status)
        goto cleanup;
    for (unsigned mode = 0; mode <= 1 && !status; ++mode) {
        for (unsigned kind = 0; kind < 3 && !status; ++kind) {
            *mode_pointer = mode;
            if (kind == 0)
                status = ZwSetValueKey(callback_key, &value_name, 0, 4,
                                        &value, sizeof(value));
            else if (kind == 1)
                status = dynamic_set(callback_key, &value_name, 0, 4,
                                      &value, sizeof(value));
            else
                status = RtlWriteRegistryValue(0x40000000,
                    (const uint16_t *)callback_key, u"Mode", 4,
                    &value, sizeof(value));
            if (!status && *mode_pointer != mode)
                status = (int32_t)0xe0190007;
            *mode_pointer = original;
        }
    }
    if (!status && (pre_calls != 6 || post_calls != 6))
        status = (int32_t)0xe0190004;
    if (!status && observed_mode)
        status = (int32_t)0xe0190005;
    if (!status && nested_status)
        status = (int32_t)0xe0190006;
    int32_t unregistered = CmUnRegisterCallback(cookie);
    if (!status)
        status = unregistered;
    *mode_pointer = 1;
    if (!status &&
        (NtQuerySystemInformation(0xa5, output, sizeof(output), NULL) !=
             (int32_t)0xc0000005 ||
         ZwQuerySystemInformation(0xa5, output, sizeof(output), NULL) ||
         *mode_pointer != 1 ||
         ZwSetValueKey((void *)(uintptr_t)0x1234, &value_name, 0, 4,
                       &value, sizeof(value)) != (int32_t)0xc0000008 ||
         *mode_pointer != 1))
        status = (int32_t)0xe0190008;
    *mode_pointer = original;
    if (!status)
        status = (int32_t)verify_runtime_calls();
#endif
cleanup:
    *mode_pointer = original;
    ZwDeleteKey(callback_key);
    ZwClose(callback_key);
    return status;
}
