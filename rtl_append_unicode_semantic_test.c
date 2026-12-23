#include <stdint.h>
#include <stddef.h>

typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef struct { USHORT Length, MaximumLength; ULONG Padding; uint16_t *Buffer; } UNICODE_STRING;
__declspec(dllimport) NTSTATUS RtlAppendUnicodeStringToString(
    UNICODE_STRING *destination, const UNICODE_STRING *source);
__declspec(dllimport) NTSTATUS RtlAppendUnicodeToString(
    UNICODE_STRING *destination, const uint16_t *source);
__declspec(dllimport) int wcscmp(const uint16_t *left, const uint16_t *right);
__declspec(dllimport) int wcsncmp(const uint16_t *left, const uint16_t *right,
                                 size_t count);
__declspec(dllimport) int wcscpy_s(uint16_t *destination, size_t count,
                                  const uint16_t *source);
__declspec(dllimport) NTSTATUS RtlUnicodeStringToInteger(
    const UNICODE_STRING *source, ULONG base, ULONG *output);
__declspec(dllimport) void qsort(void *base, size_t count, size_t width,
                                 int (*compare)(const void *, const void *));
__declspec(dllimport) ULONG RtlNtStatusToDosErrorNoTeb(NTSTATUS status);
static uint16_t long_source[0x8000];
static void DriverUnload(void *driver) { (void)driver; }
static void (*volatile unload_target)(void *) = DriverUnload;

struct sort_element {
    uint8_t key;
    uint8_t index;
    uint8_t guard;
};

static unsigned int sort_comparisons;
static uint16_t sort_pairs[6];
static int sort_callback_failed;

static int compare_elements(const void *first, const void *second)
{
    const struct sort_element *left = first;
    const struct sort_element *right = second;

    if (wcscmp(u"A", u"B") != -1)
        sort_callback_failed = 1;
    if (sort_comparisons < sizeof(sort_pairs) / sizeof(*sort_pairs))
        sort_pairs[sort_comparisons] = (left->index << 8) | right->index;
    ++sort_comparisons;
    return (int)left->key - (int)right->key;
}

static NTSTATUS test_qsort(void)
{
    static const uint16_t expected_pairs[] = {0x100, 0x200, 0x300,
                                              0x103, 0x203, 0x103};
    static const uint8_t expected_indices[] = {1, 3, 2, 0};
    struct sort_element small[] = { {3, 0, 0xff}, {1, 1, 0xfe},
                                    {3, 2, 0xfd}, {2, 3, 0xfc} };
    struct sort_element array[17];
    unsigned int seen = 0;

    sort_comparisons = 0;
    sort_callback_failed = 0;
    qsort(NULL, 0, sizeof(*small), compare_elements);
    qsort(NULL, 2, sizeof(*small), compare_elements);
    qsort(small, 1, sizeof(*small), compare_elements);
    qsort(small, 4, 0, compare_elements);
    qsort(small, 4, sizeof(*small), NULL);
    if (sort_comparisons || small[0].index || small[3].index != 3)
        return (NTSTATUS)0xc0024160;

    qsort(small, 4, sizeof(*small), compare_elements);
    if (sort_callback_failed || sort_comparisons != 6)
        return (NTSTATUS)0xc0024161;
    for (unsigned int i = 0; i < 6; ++i)
        if (sort_pairs[i] != expected_pairs[i])
            return (NTSTATUS)0xc0024162;
    for (unsigned int i = 0; i < 4; ++i)
        if (small[i].index != expected_indices[i] ||
            small[i].guard != (uint8_t)~small[i].index)
            return (NTSTATUS)0xc0024163;

    for (unsigned int i = 0; i < 17; ++i)
        array[i] = (struct sort_element){ (i * 7 + 3) % 5, i, (uint8_t)~i };
    sort_comparisons = 0;
    qsort(array, 17, sizeof(*array), compare_elements);
    if (sort_callback_failed || !sort_comparisons || sort_pairs[0] != 8)
        return (NTSTATUS)0xc0024164;
    for (unsigned int i = 0; i < 17; ++i) {
        unsigned int index = array[i].index;

        if (index >= 17 || (seen & (1U << index)) ||
            array[i].guard != (uint8_t)~index ||
            array[i].key != (index * 7 + 3) % 5 ||
            (i && array[i - 1].key > array[i].key))
            return (NTSTATUS)0xc0024165;
        seen |= 1U << index;
    }
    for (unsigned int i = 0; i < 17; ++i)
        array[i] = (struct sort_element){ 1, i, (uint8_t)~i };
    qsort(array, 17, sizeof(*array), compare_elements);
    for (unsigned int i = 0; i < 17; ++i)
        if (array[i].key != 1 || array[i].index != i ||
            array[i].guard != (uint8_t)~i)
            return (NTSTATUS)0xc0024166;
    return sort_callback_failed ? (NTSTATUS)0xc0024167 : 0;
}

static NTSTATUS test_status_conversion(void)
{
    static const struct { ULONG status, error; } cases[] = {
        { 0, 0 },
        { 0x103, 997 },
        { 0xe1234567, 0xe1234567 },
        { 0x80070005, 5 },
        { 0xc0071234, 0x1234 },
        { 0x81070005, 317 },
        { 0xc0010042, 0x42 },
        { 0xd0010042, 0x42 },
        { 0xc0000005, 998 },
        { 0xd0000005, 998 },
        { 0x001c0001, 0x001f0001 },
        { 0xc0000022, 5 },
        { 0x81234567, 317 },
        { 0xffffffff, 0xffffffff },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i)
        if (RtlNtStatusToDosErrorNoTeb((NTSTATUS)cases[i].status) != cases[i].error)
            return (NTSTATUS)(0xc0024180 + i);
    return 0;
}

static NTSTATUS test_integer(void)
{
    static const struct {
        const uint16_t *text;
        USHORT length;
        ULONG base;
        ULONG result;
        NTSTATUS status;
    } cases[] = {
        { u" \t-0xAfx", 16, 0, (ULONG)-175, 0 },
        { u"+0b1012", 14, 0, 5, 0 },
        { u"0o078", 10, 0, 7, 0 },
        { u"0Xff", 8, 0, 0, 0 },
        { u"0x20", 8, 16, 0, 0 },
        { u"4294967297", 20, 10, 1, 0 },
        { u"13", 2, 10, 1, 0 },
        { u"  -", 6, 10, 0, 0 },
        { u"123", 3, 10, 0, (NTSTATUS)0xc000000d },
        { u"123", 6, 3, 0, (NTSTATUS)0xc000000d },
        { NULL, 0, 0, 0, (NTSTATUS)0xc000000d },
    };

    for (size_t index = 0; index < sizeof(cases) / sizeof(*cases); ++index) {
        UNICODE_STRING source = {
            cases[index].length, cases[index].length, 0,
            (uint16_t *)cases[index].text,
        };
        ULONG result = 0xeeeeeeee;

        if (RtlUnicodeStringToInteger(&source, cases[index].base, &result) !=
                cases[index].status || result != cases[index].result)
            return (NTSTATUS)(0xc0024140 + index);
    }
    return 0;
}

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    uint16_t destination_buffer[8] = { 'A', 'B', 0xeeee, 0xeeee };
    uint16_t source_buffer[3] = { 'C', 'D', 'E' };
    UNICODE_STRING destination = { 4, 12, 0, destination_buffer };
    UNICODE_STRING source = { 6, 6, 0, source_buffer };
    UNICODE_STRING empty = { 0, 0, 0, NULL };
    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_target;
    if (RtlAppendUnicodeStringToString(&destination, &source) ||
        destination.Length != 10 || destination_buffer[0] != 'A' ||
        destination_buffer[1] != 'B' || destination_buffer[2] != 'C' ||
        destination_buffer[3] != 'D' || destination_buffer[4] != 'E' ||
        destination_buffer[5] != 0)
        return (NTSTATUS)0xc0024101;
    destination.Length = 2;
    destination.MaximumLength = 6;
    destination_buffer[1] = 'Z';
    if (RtlAppendUnicodeStringToString(&destination, &source) !=
            (NTSTATUS)0xc0000023 || destination.Length != 2 ||
        destination_buffer[1] != 'Z')
        return (NTSTATUS)0xc0024102;
    destination.Length = 2;
    destination.MaximumLength = 8;
    destination_buffer[1] = 'B';
    destination_buffer[2] = 0xeeee;
    destination_buffer[4] = 0xeeee;
    NTSTATUS boundary_status = RtlAppendUnicodeStringToString(
        &destination, &source);
    if (boundary_status)
        return (NTSTATUS)0xc0024110;
    if (destination.Length != 8)
        return (NTSTATUS)0xc0024111;
    if (destination_buffer[1] != 'C')
        return (NTSTATUS)0xc0024112;
    if (destination_buffer[2] != 'D')
        return (NTSTATUS)0xc0024113;
    if (destination_buffer[3] != 'E')
        return (NTSTATUS)0xc0024114;
    if (destination_buffer[4] != 0xeeee)
        return (NTSTATUS)0xc0024115;
    if (RtlAppendUnicodeStringToString(NULL, &empty))
        return (NTSTATUS)0xc0024104;

    static const uint16_t left[] = { 'P', 0xfffe, 0 };
    static const uint16_t right[] = { 'P', 0x12, 0 };
    static const uint16_t suffix[] = { 'C', 'D', 0 };
    static const uint16_t empty_source[] = { 0 };
    if (wcscmp(left, right) != 1 || wcscmp(right, left) != -1 ||
        wcscmp(left, left) || wcsncmp(NULL, NULL, 0) ||
        wcsncmp(left, right, 1) || wcsncmp(left, right, 2) != 0xffec ||
        wcsncmp(right, left, 8) != -0xffec || wcsncmp(left, left, 8))
        return (NTSTATUS)0xc0024120;
    if (RtlAppendUnicodeToString(NULL, NULL) ||
        RtlAppendUnicodeToString(&empty, empty_source) || empty.Length)
        return (NTSTATUS)0xc0024121;
    destination.Length = 2;
    destination.MaximumLength = 8;
    destination_buffer[1] = destination_buffer[2] = destination_buffer[3] = 0xeeee;
    if (RtlAppendUnicodeToString(&destination, suffix) ||
        destination.Length != 6 || destination_buffer[1] != 'C' ||
        destination_buffer[2] != 'D' || destination_buffer[3] != 0)
        return (NTSTATUS)0xc0024122;
    destination.Length = 2;
    destination.MaximumLength = 6;
    destination_buffer[3] = 0xeeee;
    if (RtlAppendUnicodeToString(&destination, suffix) ||
        destination.Length != 6 || destination_buffer[3] != 0xeeee ||
        RtlAppendUnicodeToString(&destination, suffix) != (NTSTATUS)0xc0000023 ||
        destination.Length != 6)
        return (NTSTATUS)0xc0024123;
    destination.MaximumLength = 8;
    if (RtlAppendUnicodeToString(&destination, empty_source) ||
        destination.Length != 6 || destination_buffer[3] != 0)
        return (NTSTATUS)0xc0024124;
    for (size_t index = 0; index < 0x7fff; ++index)
        long_source[index] = 'Q';
    if (RtlAppendUnicodeToString(&destination, long_source) != (NTSTATUS)0xc0000023 ||
        destination.Length != 6 || destination_buffer[3] != 0)
        return (NTSTATUS)0xc0024125;
    destination.Length = 4;
    destination.MaximumLength = 14;
    destination_buffer[0] = 'A';
    destination_buffer[1] = 'B';
    destination_buffer[2] = 'C';
    destination_buffer[3] = 'D';
    destination_buffer[4] = 0;
    if (RtlAppendUnicodeToString(&destination, destination_buffer) ||
        destination.Length != 12 || destination_buffer[2] != 'A' ||
        destination_buffer[3] != 'B' || destination_buffer[4] != 'C' ||
        destination_buffer[5] != 'D' || destination_buffer[6] != 0)
        return (NTSTATUS)0xc0024126;
    destination_buffer[0] = 0xeeee;
    if (wcscpy_s(destination_buffer, 0, suffix) != 22 ||
        destination_buffer[0] != 0xeeee || wcscpy_s(NULL, 3, suffix) != 22 ||
        wcscpy_s(destination_buffer, 3, NULL) != 22 || destination_buffer[0])
        return (NTSTATUS)0xc0024127;
    if (wcscpy_s(destination_buffer, 2, suffix) != 34 ||
        destination_buffer[0] || destination_buffer[1] != 'D' ||
        wcscpy_s(destination_buffer, 3, suffix) ||
        destination_buffer[0] != 'C' || destination_buffer[1] != 'D' ||
        destination_buffer[2])
        return (NTSTATUS)0xc0024128;
    NTSTATUS status = test_integer();
    if (!status)
        status = test_qsort();
    return status ? status : test_status_conversion();
}
