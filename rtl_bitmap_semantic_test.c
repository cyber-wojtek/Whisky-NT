#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>

typedef uint8_t UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;

__declspec(dllimport) size_t RtlCompareMemory(
    const void *left, const void *right, size_t length);
__declspec(dllimport) int _vsnwprintf(
    uint16_t *buffer, size_t count, const uint16_t *format,
    const char *arguments);

static int test_vsnwprintf(uint16_t *buffer, size_t count,
                           const uint16_t *format, ...)
{
    va_list arguments;
    int result;

    va_start(arguments, format);
    result = _vsnwprintf(buffer, count, format, (const char *)arguments);
    va_end(arguments);
    return result;
}

static int test_wide_formatting(void)
{
    static const uint16_t format[] = u"ACPI(%ws):%04x";
    static const uint16_t device[] = u"PNP0C08";
    static const uint16_t expected[] = u"ACPI(PNP0C08):00a5";
    static const uint16_t kmdf_format[] = u"%s%d";
    static const uint16_t kmdf_prefix[] = u"\\Device\\KMDF";
    static const uint16_t kmdf_expected[] = u"\\Device\\KMDF0";
    uint16_t component[16] = {};
    uint16_t number[8] = {};
    uint16_t output[32] = {};
    uint16_t kmdf_name[17] = {};
    uint16_t truncated[5] = {};
    int result = test_vsnwprintf(component, 16, u"%ws", device);

    if (result != 7)
        return 0x1100 | ((uint32_t)result & 0xff);
    for (unsigned index = 0; index < 7; ++index)
        if (component[index] != device[index])
            return 0x1200 | index;

    result = test_vsnwprintf(number, 8, u"%04x", 0xa5U);
    if (result != 4)
        return 0x1300 | ((uint32_t)result & 0xff);
    if (number[0] != '0' || number[1] != '0' ||
        number[2] != 'a' || number[3] != '5')
        return 0x1400;

    result = test_vsnwprintf(output, 32, format, device, 0xa5U);

    if (result != 18)
        return 0x1500 | ((uint32_t)result & 0xff);
    for (unsigned index = 0; index < 18; ++index)
        if (output[index] != expected[index])
            return 0x1600 | index;
    result = test_vsnwprintf(kmdf_name, 17, kmdf_format, kmdf_prefix, 0);
    if (result != 13)
        return 0x1610 | ((uint32_t)result & 0xff);
    for (unsigned index = 0; index < 13; ++index)
        if (kmdf_name[index] != kmdf_expected[index])
            return 0x1620 | index;
    result = test_vsnwprintf(truncated, 4, u"%ws", u"abcdef");
    if (result >= 0 || truncated[0] != 'a' || truncated[1] != 'b' ||
        truncated[2] != 'c' || truncated[3] != 'd')
        return 0x1700 | ((uint32_t)result & 0xff);
    if (test_vsnwprintf(NULL, 0, u"") != 0)
        return 0x1800;
    return 0;
}

void *memset(void *destination, int value, uint64_t length)
{
    UCHAR *bytes = destination;

    for (uint64_t index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}

void *memcpy(void *destination, const void *source, uint64_t length)
{
    UCHAR *destination_bytes = destination;
    const UCHAR *source_bytes = source;

    for (uint64_t index = 0; index < length; ++index)
        destination_bytes[index] = source_bytes[index];
    return destination;
}

int memcmp(const void *left, const void *right, uint64_t length)
{
    const UCHAR *left_bytes = left;
    const UCHAR *right_bytes = right;

    for (uint64_t index = 0; index < length; ++index)
        if (left_bytes[index] != right_bytes[index])
            return (int)left_bytes[index] - (int)right_bytes[index];
    return 0;
}

struct rtl_bitmap {
    ULONG size_of_bitmap;
    ULONG reserved;
    ULONG *buffer;
};

static ULONG bits[1];
static struct rtl_bitmap bitmap;
static UCHAR topology_relationship[4096];
static uint64_t lookaside_storage[12] __attribute__((aligned(16)));
static volatile uint64_t force_base_relocation = (uint64_t)(uintptr_t)bits;

__declspec(dllimport) void RtlInitializeBitMap(struct rtl_bitmap *bitmap,
                                               ULONG *buffer,
                                               ULONG size_of_bitmap);
__declspec(dllimport) void RtlClearAllBits(struct rtl_bitmap *bitmap);
__declspec(dllimport) void RtlSetBits(struct rtl_bitmap *bitmap,
                                      ULONG starting_index,
                                      ULONG number_to_set);
__declspec(dllimport) ULONG RtlFindSetBits(struct rtl_bitmap *bitmap,
                                           ULONG number_to_find,
                                           ULONG hint_index);
__declspec(dllimport) ULONG RtlFindFirstRunClear(const struct rtl_bitmap *, ULONG *);
__declspec(dllimport) ULONG RtlFindNextForwardRunClear(const struct rtl_bitmap *, ULONG, ULONG *);
__declspec(dllimport) ULONG RtlFindLastBackwardRunClear(const struct rtl_bitmap *, ULONG, ULONG *);
__declspec(dllimport) ULONG RtlFindLongestRunClear(const struct rtl_bitmap *, ULONG *);

static int test_first_clear_run(void)
{
    ULONG words[5];
    struct rtl_bitmap search;
    ULONG start = UINT32_MAX;

    RtlInitializeBitMap(&search, 0, 0);
    if (RtlFindFirstRunClear(&search, &start) || start)
        return 1;
    for (ULONG size = 0; size <= 129; ++size) {
        for (ULONG first = 0; first <= size; ++first) {
            ULONG lengths[4] = {0, 1, 31, size - first};

            for (unsigned variant = 0; variant < 4; ++variant) {
                ULONG length = lengths[variant];

                if (length > size - first)
                    length = size - first;
                for (unsigned index = 0; index < 5; ++index)
                    words[index] = UINT32_MAX;
                for (ULONG bit = first; bit < first + length; ++bit)
                    words[bit >> 5] &= ~(1U << (bit & 31));
                /* Clear unused padding too, so a search crossing the
                 * declared boundary reports an incorrect longer run. */
                for (ULONG bit = size; bit < 160; ++bit)
                    words[bit >> 5] &= ~(1U << (bit & 31));
                RtlInitializeBitMap(&search, words, size);
                start = UINT32_MAX;
                if (RtlFindFirstRunClear(&search, &start) != length ||
                    start != (length ? first : size))
                    return 2;
                if (RtlFindLongestRunClear(&search, &start) != length ||
                    start != (length ? first : 0))
                    return 6;
                ULONG starts[6] = {0, first, first + length, size, size + 1,
                                   UINT32_MAX};
                for (unsigned probe = 0; probe < 6; ++probe) {
                    ULONG from = starts[probe];
                    ULONG expected_start = from;
                    ULONG expected_length = 0;
                    if (from < size) {
                        expected_start = length && from < first + length ?
                            (from > first ? from : first) : size;
                        if (expected_start < size)
                            expected_length = first + length - expected_start;
                    }
                    if (RtlFindNextForwardRunClear(&search, from, &start) !=
                            expected_length || start != expected_start)
                        return 5;
                    expected_start = from;
                    expected_length = 0;
                    if (from < size) {
                        expected_start = 0;
                        if (length && from >= first) {
                            ULONG end = from < first + length ? from + 1 : first + length;
                            expected_start = first;
                            expected_length = end - first;
                        }
                    }
                    if (RtlFindLastBackwardRunClear(&search, from, &start) !=
                            expected_length || start != expected_start)
                        return 7;
                }
                for (ULONG bit = 0; bit < size; ++bit) {
                    unsigned expected = bit < first || bit >= first + length;
                    if (((words[bit >> 5] >> (bit & 31)) & 1) != expected)
                        return 3;
                }
            }
        }
    }
    words[0] = ~0xcu;
    words[1] = 0;
    RtlInitializeBitMap(&search, words, 64);
    if (RtlFindFirstRunClear(&search, &start) != 2 || start != 2)
        return 4;
    if (RtlFindLongestRunClear(&search, &start) != 32 || start != 32 ||
        RtlFindLastBackwardRunClear(&search, 40, &start) != 9 || start != 32)
        return 8;
    words[0] = ~0x30cu;
    RtlInitializeBitMap(&search, words, 32);
    if (RtlFindLongestRunClear(&search, &start) != 2 || start != 2 ||
        RtlFindLastBackwardRunClear(&search, 31, &start) != 2 || start != 8)
        return 9;
    return 0;
}
__declspec(dllimport) NTSTATUS ZwQuerySystemInformationEx(
    ULONG information_class, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length, ULONG *return_length);
__declspec(dllimport) NTSTATUS ZwQuerySystemInformation(
    ULONG information_class, void *buffer, ULONG buffer_length,
    ULONG *return_length);
__declspec(dllimport) NTSTATUS NtQuerySystemInformation(
    ULONG information_class, void *buffer, ULONG buffer_length,
    ULONG *return_length);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void RtlInitializeRangeList(void *range_list);
__declspec(dllimport) NTSTATUS RtlAddRange(
    void *range_list, uint64_t start, uint64_t end, UCHAR attributes,
    ULONG flags, void *user_data, void *owner);
__declspec(dllimport) NTSTATUS RtlDeleteRange(
    void *range_list, uint64_t start, uint64_t end, void *owner);
__declspec(dllimport) NTSTATUS RtlDeleteOwnersRanges(
    void *range_list, void *owner);
__declspec(dllimport) NTSTATUS RtlGetFirstRange(
    void *range_list, void *iterator, void **range_out);
__declspec(dllimport) NTSTATUS RtlGetNextRange(
    void *iterator, void **range_out, UCHAR move_backward);
__declspec(dllimport) NTSTATUS RtlCopyRangeList(
    void *destination, void *source);
__declspec(dllimport) void RtlInvertRangeList(
    void *destination, void *source);
__declspec(dllimport) NTSTATUS RtlInvertRangeListEx(
    void *destination, void *source, UCHAR attributes,
    void *user_data, void *owner);
__declspec(dllimport) NTSTATUS RtlIsRangeAvailable(
    void *range_list, uint64_t start, uint64_t end, UCHAR flags,
    UCHAR attributes, void *context, void *callback, UCHAR *available);
__declspec(dllimport) NTSTATUS RtlFindRange(
    void *range_list, uint64_t minimum, uint64_t maximum,
    uint64_t length, uint64_t alignment, UCHAR attributes, UCHAR flags,
    void *context, void *callback, uint64_t *start);
__declspec(dllimport) void RtlFreeRangeList(void *range_list);
__declspec(dllimport) void RtlRunOnceInitialize(uint64_t *run_once);
__declspec(dllimport) NTSTATUS RtlRunOnceBeginInitialize(
    uint64_t *run_once, ULONG flags, uint64_t *context);
__declspec(dllimport) NTSTATUS RtlRunOnceComplete(
    uint64_t *run_once, ULONG flags, uint64_t context);
__declspec(dllimport) NTSTATUS RtlRunOnceExecuteOnce(
    uint64_t *run_once,
    UCHAR (*init_routine)(uint64_t *run_once, void *parameter,
                          void **context),
    void *parameter, void **context);
__declspec(dllimport) NTSTATUS ZwPowerInformation(
    ULONG information_level, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length);
__declspec(dllimport) ULONG KeQueryActiveProcessorCount(
    uint64_t *active_processors_affinity_mask);
__declspec(dllimport) ULONG KeQueryActiveProcessorCountEx(USHORT group_number);
__declspec(dllimport) ULONG KeQueryMaximumProcessorCount(void);

struct rtl_range_callback_context {
    uint32_t calls;
    uint32_t invalid;
};

static UCHAR RtlAllowRange(void *context, void *range)
{
    struct rtl_range_callback_context *state = context;

    if (!range || !state || *(uint64_t *)range != 0x100 ||
        *(uint64_t *)((UCHAR *)range + 8) != 0x1ff)
        state->invalid = 1;
    ++state->calls;
    return 1;
}
__declspec(dllimport) ULONG KeQueryMaximumProcessorCountEx(USHORT group_number);
__declspec(dllimport) USHORT KeQueryMaximumGroupCount(void);
__declspec(dllimport) uint64_t KeQueryGroupAffinity(USHORT group_number);
__declspec(dllimport) void ExInitializeNPagedLookasideList(
    void *list, void *allocate, void *free, ULONG flags,
    uint64_t size, ULONG tag, USHORT depth);
__declspec(dllimport) void ExDeleteNPagedLookasideList(void *list);
__declspec(dllimport) NTSTATUS ExCreateCallback(
    void **callback_object, void *attributes, UCHAR create,
    UCHAR allow_multiple);
__declspec(dllimport) void *ExRegisterCallback(
    void *callback_object, void *routine, void *context);
__declspec(dllimport) void ExUnregisterCallback(void *registration);
__declspec(dllimport) void ExNotifyCallback(void *callback_object,
                                            void *argument1,
                                            void *argument2);
__declspec(dllimport) NTSTATUS HalGetInterruptTargetInformation(
    ULONG information_class, ULONG processor_index, ULONG information[6]);
__declspec(dllimport) NTSTATUS EmClientQueryRuleState(
    const UCHAR rule_id[16], ULONG *state);
__declspec(dllimport) NTSTATUS EmClientRuleEvaluate(
    const UCHAR rule_id[16], const void *entry_data,
    ULONG rule_index, ULONG *state);
__declspec(dllimport) NTSTATUS EmProviderRegister(
    void *provider_owner, const void *provider_descriptors,
    ULONG provider_descriptor_count, const void *interface_descriptors,
    ULONG interface_descriptor_count, void **registration_out);
__declspec(dllimport) void *PsJobType;
struct hal_dispatch_table {
    ULONG version;
    ULONG padding;
    void *routines[64];
};
__declspec(dllimport) struct hal_dispatch_table HalDispatchTable;
typedef NTSTATUS (__attribute__((ms_abi)) *hal_query_system_information_fn)(
    ULONG, ULONG, void *, ULONG *);

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    uint64_t buffer;
};

struct object_attributes {
    ULONG length;
    ULONG padding;
    uint64_t root_directory;
    uint64_t object_name;
    ULONG attributes;
    ULONG padding2;
    uint64_t security_descriptor;
    uint64_t security_quality_of_service;
};
__declspec(dllimport) NTSTATUS NtQuerySystemInformationEx(
    ULONG information_class, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length, ULONG *return_length);

static ULONG run_once_callback_count;
static UCHAR run_once_callback_success = 1;
static ULONG callback_notification_count;
static ULONG callback_notification_error;
static ULONG callback_context_value = 0x5931;
uint32_t rtl_hash_semantic_test(void);
uint32_t rtl_debug_print_semantic_test(void);

static UCHAR run_once_initializer(uint64_t *run_once, void *parameter,
                                  void **context)
{
    (void)run_once;
    ++run_once_callback_count;
    *context = parameter;
    return run_once_callback_success;
}

static void callback_notification(void *context, void *argument1,
                                  void *argument2)
{
    ++callback_notification_count;
    if (context != &callback_context_value || argument1 != (void *)0x1234 ||
        argument2 != (void *)0x5678)
        callback_notification_error = 1;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    static const UCHAR compare_left[] = {0, 1, 2, 3, 4};
    static const UCHAR compare_right[] = {0, 1, 2, 9, 4};

    (void)driver_object;
    (void)registry_path;
    (void)force_base_relocation;

    int clear_run_status = test_first_clear_run();
    if (clear_run_status)
        return (NTSTATUS)(0xc0020600 + clear_run_status);

    uint32_t hash_status = rtl_hash_semantic_test();
    if (hash_status)
        return (NTSTATUS)(0xc0020700 + hash_status);

    uint32_t debug_print_status = rtl_debug_print_semantic_test();
    if (debug_print_status)
        return (NTSTATUS)(0xc0020800 + debug_print_status);

    int wide_format_status = test_wide_formatting();
    if (wide_format_status)
        return (NTSTATUS)(0xc0020100 + wide_format_status);

    if (RtlCompareMemory(NULL, NULL, 0) ||
        RtlCompareMemory(compare_left + 1, compare_right + 1, 4) != 2 ||
        RtlCompareMemory(compare_left, compare_left, sizeof(compare_left)) !=
            sizeof(compare_left))
        return (NTSTATUS)0xc0020080;

    RtlInitializeBitMap(&bitmap, bits, 16);
    RtlClearAllBits(&bitmap);
    RtlSetBits(&bitmap, 5, 3);
    if (RtlFindSetBits(&bitmap, 2, 5) != 5)
        return (NTSTATUS)0xc0020001;

    RtlClearAllBits(&bitmap);
    RtlSetBits(&bitmap, 0, 2);
    RtlSetBits(&bitmap, 10, 2);
    if (RtlFindSetBits(&bitmap, 2, 10) != 10)
        return (NTSTATUS)0xc0020002;
    if (RtlFindSetBits(&bitmap, 2, 16) != 0)
        return (NTSTATUS)0xc0020003;

    RtlClearAllBits(&bitmap);
    RtlSetBits(&bitmap, 12, 4);
    if (RtlFindSetBits(&bitmap, 3, 14) != 12)
        return (NTSTATUS)0xc0020004;

    if (RtlFindSetBits(&bitmap, 0, 9) != 8)
        return (NTSTATUS)0xc0020005;
    RtlClearAllBits(&bitmap);
    if (RtlFindSetBits(&bitmap, 1, 0) != UINT32_MAX)
        return (NTSTATUS)0xc0020006;

    ULONG hal_interrupt_target[6];
    memset(hal_interrupt_target, 0xff, sizeof(hal_interrupt_target));
    NTSTATUS status = HalGetInterruptTargetInformation(
        2, 0, hal_interrupt_target);
    if (status || hal_interrupt_target[0] != 2 ||
        hal_interrupt_target[1] != 0 || hal_interrupt_target[2] != 0 ||
        hal_interrupt_target[3] != 0 || hal_interrupt_target[4] != 0 ||
        hal_interrupt_target[5] != 2)
        return (NTSTATUS)0xc0020032;
    memset(hal_interrupt_target, 0xff, sizeof(hal_interrupt_target));
    status = HalGetInterruptTargetInformation(0, UINT32_MAX,
                                               hal_interrupt_target);
    if (status != (NTSTATUS)0xc0000225 || hal_interrupt_target[0] != 0 ||
        hal_interrupt_target[1] != 0 || hal_interrupt_target[2] != 0 ||
        hal_interrupt_target[3] != 0 || hal_interrupt_target[4] != 0 ||
        hal_interrupt_target[5] != 2)
        return (NTSTATUS)0xc0020033;
    if (HalGetInterruptTargetInformation(1, 0, hal_interrupt_target) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020034;

    hal_query_system_information_fn hal_query =
        (hal_query_system_information_fn)HalDispatchTable.routines[0];
    if (!hal_query || HalDispatchTable.version != 4)
        return (NTSTATUS)0xc0020046;
    UCHAR secondary_information[56];
    for (ULONG index = 0; index < sizeof(secondary_information); ++index)
        secondary_information[index] = 0xa5;
    ULONG secondary_length = 0xfeedface;
    status = hal_query(0x1c, sizeof(secondary_information) - 1,
                       secondary_information, &secondary_length);
    if (status == (NTSTATUS)0xc0000148) {
        if (secondary_length != 0xfeedface)
            return (NTSTATUS)0xc0020047;
    } else if (status != (NTSTATUS)0xc0000004 || secondary_length != 0) {
        return (NTSTATUS)0xc0020047;
    }
    for (ULONG index = 0; index < sizeof(secondary_information); ++index)
        if (secondary_information[index] != 0xa5)
            return (NTSTATUS)0xc0020047;
    secondary_length = 0xfeedface;
    status = hal_query(0x1c, sizeof(secondary_information),
                       secondary_information, &secondary_length);
    if (status == (NTSTATUS)0xc0000148) {
        if (secondary_length != 0xfeedface)
            return (NTSTATUS)0xc0020048;
        for (ULONG index = 0; index < sizeof(secondary_information); ++index)
            if (secondary_information[index] != 0xa5)
                return (NTSTATUS)0xc0020049;
    } else {
        if (status != (NTSTATUS)0xc0000001 || secondary_length != 56)
            return (NTSTATUS)0xc0020048;
        for (ULONG index = 0; index < sizeof(secondary_information); ++index)
            if (secondary_information[index] != 0)
                return (NTSTATUS)0xc0020049;
    }

    static const UCHAR known_rule[16] = {
        0x3c, 0x17, 0x69, 0xff, 0x34, 0x28, 0x0c, 0x4e,
        0xb7, 0x6b, 0xd6, 0xe8, 0xd4, 0xd0, 0x89, 0x76,
    };
    const void *entry_objects[1] = { known_rule };
    ULONG rule_state = UINT32_MAX;
    status = EmClientQueryRuleState(known_rule, &rule_state);
    if (status != (NTSTATUS)0xc0000006 || rule_state != 1)
        return (NTSTATUS)0xc0020035;
    if (EmClientQueryRuleState(NULL, &rule_state) !=
            (NTSTATUS)0xc000000d ||
        EmClientQueryRuleState(known_rule, NULL) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020036;
    rule_state = 0xdeadbeef;
    if (EmClientRuleEvaluate(NULL, entry_objects, 1, &rule_state) !=
            (NTSTATUS)0xc000000d ||
        rule_state != 0xdeadbeef ||
        EmClientRuleEvaluate(known_rule, NULL, 1, &rule_state) !=
            (NTSTATUS)0xc000000d ||
        rule_state != 0xdeadbeef ||
        EmClientRuleEvaluate(known_rule, entry_objects, 0, &rule_state) !=
            (NTSTATUS)0xc000000d ||
        rule_state != 0xdeadbeef ||
        EmClientRuleEvaluate(known_rule, known_rule, 1, NULL) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc002004b;
    rule_state = UINT32_MAX;
    status = EmClientRuleEvaluate(known_rule, entry_objects, 1, &rule_state);
    if (status != (NTSTATUS)0xc0000006 || rule_state != 1)
        return (NTSTATUS)0xc002004c;

    void *registration = (void *)(uintptr_t)0x12345678;
    status = EmProviderRegister(NULL, NULL, 0, NULL, 0, &registration);
    if (status != (NTSTATUS)0xc000000d ||
        registration != (void *)(uintptr_t)0x12345678)
        return (NTSTATUS)0xc002004a;

    if (!PsJobType)
        return (NTSTATUS)0xc0020037;
    const UCHAR *job_type = PsJobType;
    const USHORT *job_name = *(const USHORT *const *)(job_type + 0x18);
    if (*(const USHORT *)(job_type + 0x10) != 6 || !job_name ||
        job_name[0] != 'J' || job_name[1] != 'o' || job_name[2] != 'b' ||
        *(const ULONG *)(job_type + 0x4c) != 0x00020004U ||
        *(const ULONG *)(job_type + 0x50) != 0x0002000bU ||
        *(const ULONG *)(job_type + 0x54) != 0x00120000U ||
        *(const ULONG *)(job_type + 0x58) != 0x001f003fU ||
        *(const ULONG *)(job_type + 0x5c) != 0x001f003fU)
        return (NTSTATUS)0xc0020038;

    struct {
        ULONG gsiv;
        UCHAR controller_interrupt;
        UCHAR edge_interrupt;
        UCHAR primary_interrupt;
        UCHAR reserved;
        uint64_t target_mask;
        USHORT target_group;
        USHORT target_reserved[3];
    } steering_query = {
        .gsiv = UINT32_MAX,
        .controller_interrupt = 1,
    };
    ULONG steering_enabled = UINT32_MAX;
    ULONG returned_length = 0;
    status = ZwQuerySystemInformationEx(
        0xb4, &steering_query, sizeof(steering_query), &steering_enabled,
        sizeof(steering_enabled), &returned_length);
    if (status || steering_enabled != 0 ||
        returned_length != sizeof(steering_enabled))
        return (NTSTATUS)0xc0020007;
    steering_enabled = 0xfeedface;
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformationEx(
        0xb4, &steering_query, sizeof(steering_query) - 1,
        &steering_enabled, sizeof(steering_enabled), &returned_length);
    if (status != (NTSTATUS)0xc0000004 ||
        returned_length != 0xfeedface || steering_enabled != 0xfeedface)
        return (NTSTATUS)0xc0020008;
    steering_enabled = 0xfeedface;
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformationEx(
        0xb4, &steering_query, sizeof(steering_query) + 1,
        &steering_enabled, sizeof(steering_enabled), &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length != 0xfeedface ||
        steering_enabled != 0xfeedface)
        return (NTSTATUS)0xc0020025;

    UCHAR boot_graphics[32];
    for (ULONG index = 0; index < sizeof(boot_graphics); ++index)
        boot_graphics[index] = 0xff;
    returned_length = 0;
    status = ZwQuerySystemInformation(0x7e, boot_graphics,
                                      sizeof(boot_graphics),
                                      &returned_length);
    if (status || returned_length != sizeof(boot_graphics))
        return (NTSTATUS)0xc0020016;
    for (ULONG index = 0; index < sizeof(boot_graphics); ++index)
        if (boot_graphics[index] != 0)
            return (NTSTATUS)0xc0020017;

    UCHAR basic_information[0x40] = {};
    uint64_t group_zero_affinity = 0;
    ULONG group_zero_processors = KeQueryActiveProcessorCount(
        &group_zero_affinity);
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformation(0, basic_information, 0x3f,
                                      &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length != 0x40)
        return (NTSTATUS)0xc0020039;
    memset(basic_information, 0xa5, sizeof(basic_information));
    returned_length = 0;
    status = ZwQuerySystemInformation(0, basic_information,
                                      sizeof(basic_information),
                                      &returned_length);
    if (status || returned_length != 0x40 ||
        *(ULONG *)(basic_information + 0x08) != 0x1000 ||
        *(uint64_t *)(basic_information + 0x30) != group_zero_affinity ||
        *(UCHAR *)(basic_information + 0x38) == 0 ||
        *(UCHAR *)(basic_information + 0x38) != group_zero_processors ||
        *(UCHAR *)(basic_information + 0x38) !=
            (UCHAR)__builtin_popcountll(
                *(uint64_t *)(basic_information + 0x30)) ||
        basic_information[0x1c] != 0xa5 || basic_information[0x1d] != 0xa5 ||
        basic_information[0x1e] != 0xa5 || basic_information[0x1f] != 0xa5 ||
        basic_information[0x39] != 0xa5 || basic_information[0x3a] != 0xa5 ||
        basic_information[0x3b] != 0xa5 || basic_information[0x3c] != 0xa5 ||
        basic_information[0x3d] != 0xa5 || basic_information[0x3e] != 0xa5 ||
        basic_information[0x3f] != 0xa5)
        return (NTSTATUS)0xc002003a;
    memset(basic_information, 0xa5, sizeof(basic_information));
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformation(0, basic_information,
                                      sizeof(basic_information) + 8,
                                      &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length != 0x40)
        return (NTSTATUS)0xc002003b;

    struct {
        uint64_t boot_time;
        uint64_t current_time;
        int64_t timezone_bias;
        ULONG timezone_id;
        ULONG reserved;
        uint64_t boot_time_bias;
        uint64_t sleep_time_bias;
    } time_of_day = {};
    returned_length = 0;
    status = ZwQuerySystemInformation(3, &time_of_day,
                                      sizeof(time_of_day), &returned_length);
    if (status || returned_length != sizeof(time_of_day) ||
        time_of_day.boot_time > time_of_day.current_time)
        return (NTSTATUS)0xc0020028;

    struct {
        USHORT length;
        USHORT maximum_length;
        ULONG padding;
        uint64_t buffer;
    } firmware_partition;
    UCHAR firmware_partition_buffer[128] = {};
    static const USHORT expected_firmware_path[] =
        u"\\Device\\Harddisk0\\Partition1";
    ULONG firmware_required_length = sizeof(firmware_partition) +
        sizeof(expected_firmware_path);

    struct {
        UCHAR identifier[16];
        ULONG firmware_type;
        ULONG padding;
        uint64_t flags;
    } environment = {};
    returned_length = 0;
    status = ZwQuerySystemInformation(90, &environment, sizeof(environment),
                                      &returned_length);
    if (status || returned_length != sizeof(environment) ||
        (environment.firmware_type != 1 && environment.firmware_type != 2))
        return (NTSTATUS)0xc0020060;

    /* Only the OS volume is configured. On EFI this does not identify
     * an EFI system partition, even with a full output buffer. */
    if (environment.firmware_type == 2) {
        memset(firmware_partition_buffer, 0xa5, sizeof(firmware_partition_buffer));
        for (ULONG index = 0; index < 3; ++index) {
            returned_length = 0xfeedface;
            status = ZwQuerySystemInformation(0xc8,
                index == 1 ? NULL : firmware_partition_buffer,
                index == 0 ? firmware_required_length - 1 :
                             sizeof(firmware_partition_buffer),
                &returned_length);
            if (status != (NTSTATUS)0xc0000451 || returned_length != 0xfeedface)
                return (NTSTATUS)(0xc0020061 + index);
            for (ULONG byte = 0; byte < sizeof(firmware_partition_buffer); ++byte)
                if (firmware_partition_buffer[byte] != 0xa5)
                    return (NTSTATUS)0xc0020064;
        }
    } else {
        returned_length = 0xfeedface;
        status = ZwQuerySystemInformation(0xc8, firmware_partition_buffer,
                                          firmware_required_length - 1,
                                          &returned_length);
        if (status != (NTSTATUS)0xc0000023 ||
            returned_length != firmware_required_length)
            return (NTSTATUS)0xc0020030;
        returned_length = 0xfeedface;
        status = ZwQuerySystemInformation(0xc8, NULL,
                                          sizeof(firmware_partition_buffer),
                                          &returned_length);
        if (status != (NTSTATUS)0xc0000023 ||
            returned_length != firmware_required_length)
            return (NTSTATUS)0xc0020031;
        memset(firmware_partition_buffer, 0, sizeof(firmware_partition_buffer));
        returned_length = 0;
        status = ZwQuerySystemInformation(0xc8, firmware_partition_buffer,
                                          sizeof(firmware_partition_buffer),
                                          &returned_length);
        memcpy(&firmware_partition, firmware_partition_buffer,
               sizeof(firmware_partition));
        if (status || returned_length != firmware_required_length ||
            firmware_partition.length != sizeof(expected_firmware_path) - 2 ||
            firmware_partition.maximum_length !=
                sizeof(firmware_partition_buffer) - sizeof(firmware_partition) ||
            firmware_partition.buffer !=
                (uint64_t)(uintptr_t)(firmware_partition_buffer +
                                      sizeof(firmware_partition)) ||
            memcmp((void *)(uintptr_t)firmware_partition.buffer,
                   expected_firmware_path, sizeof(expected_firmware_path)))
            return (NTSTATUS)0xc002001e;
    }

    UCHAR isolated_user_mode[16];
    returned_length = 0;
    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    status = ZwQuerySystemInformation(0xa5, isolated_user_mode,
                                      sizeof(isolated_user_mode),
                                      &returned_length);
    if (status || returned_length != sizeof(isolated_user_mode))
        return (NTSTATUS)0xc002004c;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0)
            return (NTSTATUS)0xc002004d;

    for (ULONG output_length = sizeof(isolated_user_mode) - 1;
         output_length <= sizeof(isolated_user_mode) + 1;
         output_length += 2) {
        memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
        returned_length = 0xfeedface;
        status = ZwQuerySystemInformation(0xa5, isolated_user_mode,
                                          output_length, &returned_length);
        if (status != (NTSTATUS)0xc0000004 || returned_length !=
                sizeof(isolated_user_mode))
            return (NTSTATUS)0xc002004e;
        for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
            if (isolated_user_mode[index] != 0xa5)
                return (NTSTATUS)0xc002004f;
    }

    returned_length = 0;
    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    status = NtQuerySystemInformation(0xa5, isolated_user_mode,
                                      sizeof(isolated_user_mode),
                                      &returned_length);
    if (status || returned_length != sizeof(isolated_user_mode))
        return (NTSTATUS)0xc0020050;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0)
            return (NTSTATUS)0xc0020051;

    uint64_t isolated_input = 0x12345678;
    returned_length = 0;
    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    status = ZwQuerySystemInformationEx(
        0xa5, NULL, 0, isolated_user_mode, sizeof(isolated_user_mode),
        &returned_length);
    if (status != (NTSTATUS)0xc000000d || returned_length != 0)
        return (NTSTATUS)0xc0020052;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0xa5)
            return (NTSTATUS)0xc0020053;

    returned_length = 0;
    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    status = NtQuerySystemInformationEx(
        0xa5, &isolated_input, sizeof(isolated_input),
        isolated_user_mode, sizeof(isolated_user_mode), &returned_length);
    if (status || returned_length != sizeof(isolated_user_mode))
        return (NTSTATUS)0xc0020054;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0)
            return (NTSTATUS)0xc0020055;

    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformationEx(
        0xa5, &isolated_input, sizeof(isolated_input) / 2,
        isolated_user_mode, sizeof(isolated_user_mode), &returned_length);
    if (status != (NTSTATUS)0xc000000d || returned_length != 0xfeedface)
        return (NTSTATUS)0xc0020056;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0xa5)
            return (NTSTATUS)0xc0020057;

    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformationEx(
        0xa5, NULL, sizeof(isolated_input), isolated_user_mode,
        sizeof(isolated_user_mode), &returned_length);
    if (status != (NTSTATUS)0xc000000d || returned_length != 0xfeedface)
        return (NTSTATUS)0xc0020058;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0xa5)
            return (NTSTATUS)0xc0020059;

    memset(isolated_user_mode, 0xa5, sizeof(isolated_user_mode));
    returned_length = 0xfeedface;
    status = ZwQuerySystemInformationEx(
        0xa5, &isolated_input, sizeof(isolated_input),
        isolated_user_mode, sizeof(isolated_user_mode) - 1,
        &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length !=
            sizeof(isolated_user_mode))
        return (NTSTATUS)0xc002005a;
    for (ULONG index = 0; index < sizeof(isolated_user_mode); ++index)
        if (isolated_user_mode[index] != 0xa5)
            return (NTSTATUS)0xc002005b;

    /* Exact target dispatcher reads KTHREAD.PreviousMode at +0x232. Use the
     * real thread field to distinguish Nt probing from trusted Zw calls. */
    volatile UCHAR *previous_mode = (UCHAR *)KeGetCurrentThread() + 0x232;
    UCHAR saved_mode = *previous_mode;
    *previous_mode = 1;
    status = NtQuerySystemInformation(0xa5, isolated_user_mode,
                                      sizeof(isolated_user_mode), NULL);
    *previous_mode = saved_mode;
    if (status != (NTSTATUS)0xc0000005)
        return (NTSTATUS)0xc002005c;
    *previous_mode = 1;
    status = ZwQuerySystemInformation(0xa5, isolated_user_mode,
                                      sizeof(isolated_user_mode), NULL);
    UCHAR zw_mode = *previous_mode;
    *previous_mode = saved_mode;
    if (status || zw_mode != 1)
        return (NTSTATUS)0xc002005d;
    *previous_mode = 1;
    status = NtQuerySystemInformation(0xa5, isolated_user_mode + 1,
                                      sizeof(isolated_user_mode) - 1, NULL);
    *previous_mode = saved_mode;
    if (status != (NTSTATUS)0x80000002)
        return (NTSTATUS)0xc002005e;
    *previous_mode = 1;
    status = NtQuerySystemInformationEx(
        0xa5, (UCHAR *)&isolated_input + 1, sizeof(isolated_input),
        isolated_user_mode, sizeof(isolated_user_mode), NULL);
    *previous_mode = saved_mode;
    if (status != (NTSTATUS)0x80000002)
        return (NTSTATUS)0xc002005f;

    ULONG relationship = 1;
    returned_length = 0;
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship), NULL, 0,
                                        &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length < 48 ||
        returned_length % 16)
        return (NTSTATUS)0xc0020009;
    uint8_t numa_relationship[256] = {};
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship),
                                        numa_relationship,
                                        sizeof(numa_relationship),
                                        &returned_length);
    if (status || returned_length < 48 ||
        returned_length > sizeof(numa_relationship))
        return (NTSTATUS)0xc002000a;
    uint64_t numa_masks[20] = {};
    ULONG numa_offset = 0;
    while (numa_offset < returned_length) {
        const UCHAR *record = numa_relationship + numa_offset;
        ULONG record_size;
        USHORT group_count;

        /* Each NUMA record has its own Size. ReturnLength spans all nodes. */
        if (returned_length - numa_offset < 32)
            return (NTSTATUS)0xc002000a;
        record_size = *(const ULONG *)(record + 4);
        group_count = *(const USHORT *)(record + 30);
        if (*(const ULONG *)record != 1 ||
            record_size != 32U + group_count * 16U ||
            record_size > returned_length - numa_offset)
            return (NTSTATUS)0xc002000a;
        for (unsigned index = 12; index < 30; ++index)
            if (record[index])
                return (NTSTATUS)0xc002000a;
        for (unsigned index = 0; index < group_count; ++index) {
            const UCHAR *affinity = record + 32 + index * 16;
            USHORT group = *(const USHORT *)(affinity + 8);
            uint64_t mask = *(const uint64_t *)affinity;

            if (group >= sizeof(numa_masks) / sizeof(numa_masks[0]) ||
                (numa_masks[group] & mask))
                return (NTSTATUS)0xc002000a;
            for (unsigned reserved = 10; reserved < 16; ++reserved)
                if (affinity[reserved])
                    return (NTSTATUS)0xc002000a;
            numa_masks[group] |= mask;
        }
        numa_offset += record_size;
    }
    for (unsigned group = 0; group < sizeof(numa_masks) / sizeof(numa_masks[0]); ++group)
        if (numa_masks[group] != KeQueryGroupAffinity(group))
            return (NTSTATUS)0xc002000a;

    memset(topology_relationship, 0, sizeof(topology_relationship));
    relationship = 0;
    returned_length = 0;
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship), NULL, 0,
                                        &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length < 48 ||
        returned_length % 16)
        return (NTSTATUS)0xc0020018;
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship),
                                        topology_relationship,
                                        sizeof(topology_relationship),
                                        &returned_length);
    if (status || *(ULONG *)topology_relationship != 0 ||
        *(ULONG *)(topology_relationship + 4) < 48 ||
        *(uint16_t *)(topology_relationship + 30) == 0 ||
        *(uint64_t *)(topology_relationship + 32) == 0)
        return (NTSTATUS)0xc0020019;

    relationship = 3;
    returned_length = 0;
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship),
                                        topology_relationship,
                                        sizeof(topology_relationship),
                                        &returned_length);
    if (status || *(ULONG *)topology_relationship != 3 ||
        *(ULONG *)(topology_relationship + 4) != returned_length)
        return (NTSTATUS)0xc002001a;

    relationship = 4;
    returned_length = 0;
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship),
                                        topology_relationship,
                                        sizeof(topology_relationship),
                                        &returned_length);
    if (status || *(ULONG *)topology_relationship != 4 ||
        *(ULONG *)(topology_relationship + 4) != returned_length ||
        *(uint16_t *)(topology_relationship + 8) == 0 ||
        *(uint16_t *)(topology_relationship + 10) == 0 ||
        topology_relationship[32] == 0 || topology_relationship[33] == 0 ||
        *(uint64_t *)(topology_relationship + 72) == 0)
        return (NTSTATUS)0xc002001b;

    struct {
        uint64_t forward;
        uint64_t backward;
        uint64_t lock_and_count;
        ULONG generation;
    } range_list;
    RtlInitializeRangeList(&range_list);
    if (RtlAddRange(&range_list, 0x100, 0x1ff, 0, 1, NULL, NULL) != 0 ||
        RtlAddRange(&range_list, 0x300, 0x3ff, 0, 1, NULL, NULL) != 0)
        return (NTSTATUS)0xc002000b;
    if (RtlAddRange(&range_list, 0x180, 0x280, 0, 0, NULL, NULL) !=
        (NTSTATUS)0xc0000282)
        return (NTSTATUS)0xc002000c;
    if (RtlAddRange(&range_list, 0x400, 0x3ff, 0, 1, NULL, NULL) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc002000d;
    UCHAR range_available = 0;
    if (RtlIsRangeAvailable(&range_list, 0x200, 0x2ff, 0, 0,
                            NULL, NULL, &range_available) ||
        !range_available ||
        RtlIsRangeAvailable(&range_list, 0x180, 0x280, 0, 0,
                            NULL, NULL, &range_available) ||
        range_available)
        return (NTSTATUS)0xc0020043;
    uint64_t found_range = 0;
    if (RtlFindRange(&range_list, 0x100, 0x4ff, 0x80, 0x10,
                     0, 0, NULL, NULL, &found_range) ||
        found_range != 0x480 ||
        RtlFindRange(&range_list, 0x100, 0x4ff, 0x80, 0x18,
                     0, 0, NULL, NULL, &found_range) ||
        found_range != 0x480 ||
        RtlFindRange(&range_list, 0x100, 0x4ff, 0x80, 0x1000,
                     0, 0, NULL, NULL, &found_range) !=
            (NTSTATUS)0xc000000d ||
        RtlFindRange(&range_list, 0x100, 0x4ff, 0x80, 3,
                     0, 0, NULL, NULL, &found_range) ||
        found_range != 0x480)
        return (NTSTATUS)0xc0020044;
    {
        struct rtl_range_callback_context callback_context = { 0, 0 };

        if (RtlFindRange(&range_list, 0x100, 0x1ff, 0x80, 1,
                         0, 0, &callback_context, RtlAllowRange,
                         &found_range) ||
            found_range != 0x180 || !callback_context.calls ||
            callback_context.invalid)
            return (NTSTATUS)0xc0020045;
    }
    {
        struct {
            void *range_list;
            void *child_list;
            void *current_range;
            ULONG generation;
        } iterator;
        void *range = NULL;

        if (RtlGetFirstRange(&range_list, &iterator, &range) || !range ||
            *(uint64_t *)range != 0x100 ||
            RtlGetNextRange(&iterator, &range, 1) !=
                (NTSTATUS)0x8000001a || range)
            return (NTSTATUS)0xc0020045;
    }
    RtlFreeRangeList(&range_list);
    if (range_list.forward != (uint64_t)(uintptr_t)&range_list ||
        range_list.backward != (uint64_t)(uintptr_t)&range_list)
        return (NTSTATUS)0xc002000e;

    struct {
        uint64_t forward;
        uint64_t backward;
        uint64_t lock_and_count;
        ULONG generation;
    } shared_range_list;
    RtlInitializeRangeList(&shared_range_list);
    if (RtlAddRange(&shared_range_list, 0x100, 0x1ff, 0, 2, NULL, NULL) ||
        RtlAddRange(&shared_range_list, 0x180, 0x23f, 0, 2, NULL, NULL))
        return (NTSTATUS)0xc002001f;
    RtlFreeRangeList(&shared_range_list);

    struct {
        uint64_t forward;
        uint64_t backward;
        uint64_t lock_and_count;
        ULONG generation;
    } source_ranges, copied_ranges, inverse_ranges;
    struct {
        void *range_list;
        void *child_list;
        void *current_range;
        ULONG generation;
    } range_iterator;
    ULONG first_owner_count = 0;
    ULONG second_owner_count = 0;
    static const ULONG first_owner = 1;
    static const ULONG second_owner = 2;
    void *range_entry = NULL;

    RtlInitializeRangeList(&source_ranges);
    RtlInitializeRangeList(&copied_ranges);
    RtlInitializeRangeList(&inverse_ranges);
    if (RtlAddRange(&source_ranges, 0x100, 0x1ff, 0, 0x10,
                    &first_owner_count, (void *)&first_owner) ||
        RtlAddRange(&source_ranges, 0x300, 0x3ff, 0, 0x10,
                    &second_owner_count, (void *)&second_owner) ||
        first_owner_count != 1 || second_owner_count != 1)
        return (NTSTATUS)0xc0020039;
    if (RtlGetFirstRange(&source_ranges, &range_iterator, &range_entry) ||
        !range_entry || *(uint64_t *)range_entry != 0x100 ||
        *(uint64_t *)((unsigned char *)range_entry + 8) != 0x1ff)
        return (NTSTATUS)0xc002003a;
    if (RtlGetNextRange(&range_iterator, &range_entry, 0) ||
        !range_entry || *(uint64_t *)range_entry != 0x300 ||
        *(uint64_t *)((unsigned char *)range_entry + 8) != 0x3ff ||
        RtlGetNextRange(&range_iterator, &range_entry, 0) !=
            (NTSTATUS)0x8000001a || range_entry)
        return (NTSTATUS)0xc002003b;
    if (RtlCopyRangeList(&copied_ranges, &source_ranges) ||
        *(ULONG *)((unsigned char *)&copied_ranges + 0x14) != 2 ||
        first_owner_count != 2 || second_owner_count != 2)
        return (NTSTATUS)0xc002003c;
    if (RtlDeleteRange(&source_ranges, 0x100, 0x1ff,
                       (void *)&first_owner) || first_owner_count != 1 ||
        RtlDeleteRange(&source_ranges, 0x100, 0x1ff,
                       (void *)&first_owner) != (NTSTATUS)0xc000028c)
        return (NTSTATUS)0xc002003d;
    if (RtlDeleteOwnersRanges(&source_ranges, (void *)&second_owner) ||
        second_owner_count != 1 ||
        *(ULONG *)((unsigned char *)&source_ranges + 0x14) != 0)
        return (NTSTATUS)0xc002003e;
    if (RtlDeleteOwnersRanges(&copied_ranges, (void *)&first_owner) ||
        first_owner_count != 0 ||
        RtlDeleteOwnersRanges(&copied_ranges, (void *)&second_owner) ||
        first_owner_count != 0 || second_owner_count != 0)
        return (NTSTATUS)0xc0020042;
    RtlInvertRangeList(&inverse_ranges, &copied_ranges);
    if (*(ULONG *)((unsigned char *)&inverse_ranges + 0x14) != 1)
        return (NTSTATUS)0xc002003f;
    if (RtlGetFirstRange(&inverse_ranges, &range_iterator, &range_entry) ||
        !range_entry || *(uint64_t *)range_entry != 0 ||
        *(uint64_t *)((unsigned char *)range_entry + 8) != UINT64_MAX)
        return (NTSTATUS)0xc0020040;
    RtlFreeRangeList(&source_ranges);
    RtlFreeRangeList(&copied_ranges);
    RtlFreeRangeList(&inverse_ranges);

    uint64_t run_once = 0;
    void *run_once_context = (void *)(uintptr_t)0x123450;
    RtlRunOnceInitialize(&run_once);
    if (RtlRunOnceBeginInitialize(&run_once, 1, NULL) !=
        (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc002000f;
    run_once_callback_count = 0;
    run_once_callback_success = 0;
    if (RtlRunOnceExecuteOnce(&run_once, run_once_initializer,
                              (void *)(uintptr_t)0x123450,
                              &run_once_context) !=
        (NTSTATUS)0xc0000001 || run_once != 0 || run_once_callback_count != 1)
        return (NTSTATUS)0xc0020010;
    run_once_callback_success = 1;
    if (RtlRunOnceExecuteOnce(&run_once, run_once_initializer,
                              (void *)(uintptr_t)0xabcdef0,
                              &run_once_context) != 0 ||
        run_once != 0xabcdef2 || run_once_callback_count != 2)
        return (NTSTATUS)0xc0020011;
    run_once_context = NULL;
    if (RtlRunOnceExecuteOnce(&run_once, run_once_initializer,
                              (void *)(uintptr_t)0x987650,
                              &run_once_context) != 0 ||
        run_once_context != (void *)(uintptr_t)0xabcdef0 ||
        run_once_callback_count != 2)
        return (NTSTATUS)0xc0020012;

    RtlRunOnceInitialize(&run_once);
    uint64_t completed_context = 0;
    if (RtlRunOnceBeginInitialize(&run_once, 2, NULL) != 0x103 ||
        run_once != 3 || RtlRunOnceComplete(&run_once, 2, 0x765430) != 0 ||
        run_once != 0x765432 ||
        RtlRunOnceBeginInitialize(&run_once, 0, &completed_context) != 0 ||
        completed_context != 0x765430)
        return (NTSTATUS)0xc0020013;

    struct {
        ULONG internal_type;
        ULONG version;
        ULONG extra;
    } sleep_study_query = { 63, 0xffffffff, 0x12345678 };
    uint64_t helper_block = 0x1122334455667788;
    NTSTATUS sleep_study_status = ZwPowerInformation(
        0x57, &sleep_study_query, sizeof(sleep_study_query), &helper_block,
        sizeof(helper_block));
    if (sleep_study_status)
        return (NTSTATUS)0xc0020014;
    if (!helper_block || helper_block == 0x1122334455667788)
        return (NTSTATUS)0xc0020016;
    sleep_study_query.internal_type = 0xffffffff;
    if (ZwPowerInformation(0x57, &sleep_study_query,
                           sizeof(sleep_study_query), &helper_block,
                           sizeof(helper_block)) != (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020015;

    uint64_t active_processor_mask = 0;
    ULONG group_zero_count = KeQueryActiveProcessorCount(
        &active_processor_mask);
    ULONG active_mask_bits = 0;
    for (ULONG bit = 0; bit < 64; ++bit)
        if (active_processor_mask & ((uint64_t)1 << bit))
            ++active_mask_bits;
    if (!group_zero_count ||
        KeQueryActiveProcessorCountEx(0) != group_zero_count ||
        active_mask_bits != group_zero_count ||
        KeQueryGroupAffinity(0) != active_processor_mask ||
        KeQueryGroupAffinity(KeQueryMaximumGroupCount()) != 0 ||
        KeQueryActiveProcessorCountEx(0xffff) < group_zero_count ||
        KeQueryMaximumProcessorCount() < group_zero_count ||
        KeQueryMaximumProcessorCountEx(0xffff) <
            KeQueryActiveProcessorCountEx(0xffff))
        return (NTSTATUS)0xc002001c;

    memset(lookaside_storage, 0xa5, sizeof(lookaside_storage));
    ExInitializeNPagedLookasideList(lookaside_storage, NULL, NULL, 0,
                                    sizeof(void *), 0x41554454, 0x37);
    if (*(USHORT *)((UCHAR *)lookaside_storage + 0x10) != 4 ||
        *(USHORT *)((UCHAR *)lookaside_storage + 0x12) != 0x100 ||
        *(ULONG *)((UCHAR *)lookaside_storage + 0x24) != 0 ||
        *(ULONG *)((UCHAR *)lookaside_storage + 0x28) != 0x41554454 ||
        *(ULONG *)((UCHAR *)lookaside_storage + 0x2c) != sizeof(void *))
        return (NTSTATUS)0xc002001d;
    ExDeleteNPagedLookasideList(lookaside_storage);

    static USHORT callback_path[] = {
        '\\','C','a','l','l','b','a','c','k','\\',
        'W','h','i','s','k','y','A','u','d','i','t',0
    };
    struct unicode_string callback_name = {
        sizeof(callback_path) - sizeof(USHORT), sizeof(callback_path), 0,
        (uint64_t)(uintptr_t)callback_path
    };
    struct object_attributes callback_attributes = {
        sizeof(callback_attributes), 0, 0,
        (uint64_t)(uintptr_t)&callback_name, 0x40, 0, 0, 0
    };
    void *callback_object = NULL;
    void *opened_callback_object = NULL;
    void *callback_registration;
    if (ExCreateCallback(&callback_object, &callback_attributes, 1, 1) ||
        !callback_object)
        return (NTSTATUS)0xc0020020;
    NTSTATUS open_callback_status = ExCreateCallback(
        &opened_callback_object, &callback_attributes, 0, 0);
    if (open_callback_status || opened_callback_object != callback_object)
        return (NTSTATUS)0xc0020024;
    callback_registration = ExRegisterCallback(
        callback_object, callback_notification, &callback_context_value);
    if (!callback_registration)
        return (NTSTATUS)0xc0020021;
    ExNotifyCallback(callback_object, (void *)0x1234, (void *)0x5678);
    if (callback_notification_count != 1 || callback_notification_error)
        return (NTSTATUS)0xc0020022;
    ExUnregisterCallback(callback_registration);
    ExNotifyCallback(callback_object, (void *)0x1234, (void *)0x5678);
    if (callback_notification_count != 1)
        return (NTSTATUS)0xc0020023;

    static USHORT single_callback_path[] = {
        '\\','C','a','l','l','b','a','c','k','\\',
        'W','h','i','s','k','y','S','i','n','g','l','e',0
    };
    struct unicode_string single_callback_name = {
        sizeof(single_callback_path) - sizeof(USHORT),
        sizeof(single_callback_path), 0,
        (uint64_t)(uintptr_t)single_callback_path
    };
    struct object_attributes single_callback_attributes = {
        sizeof(single_callback_attributes), 0, 0,
        (uint64_t)(uintptr_t)&single_callback_name, 0x40, 0, 0, 0
    };
    void *single_callback_object = NULL;
    void *single_callback_registration;
    if (ExCreateCallback(&single_callback_object,
                         &single_callback_attributes, 1, 0) ||
        !single_callback_object)
        return (NTSTATUS)0xc0020026;
    single_callback_registration = ExRegisterCallback(
        single_callback_object, callback_notification,
        &callback_context_value);
    if (!single_callback_registration ||
        ExRegisterCallback(single_callback_object, callback_notification,
                           &callback_context_value))
        return (NTSTATUS)0xc0020027;
    ExUnregisterCallback(single_callback_registration);
    return 0;
}
