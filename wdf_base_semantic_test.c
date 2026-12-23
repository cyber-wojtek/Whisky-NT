#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
typedef uint8_t BOOLEAN;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONG_PTR;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    uint32_t Padding;
    const uint16_t *Buffer;
} UNICODE_STRING;
typedef struct driver_object {
    uint8_t padding[0x18];
    const uint8_t *image_base;
    uint8_t padding2[0x48];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) BOOLEAN IoIsWdmVersionAvailable(uint8_t major,
                                                      uint8_t minor);
__declspec(dllimport) void IoGetStackLimits(ULONG_PTR *low_limit,
                                            ULONG_PTR *high_limit);
__declspec(dllimport) ULONG_PTR KeQueryActiveProcessors(void);
__declspec(dllimport) ULONG KeQueryActiveProcessorCountEx(USHORT group);
__declspec(dllimport) BOOLEAN KdRefreshDebuggerNotPresent(void);
__declspec(dllimport) BOOLEAN RtlPrefixUnicodeString(
    const UNICODE_STRING *prefix, const UNICODE_STRING *string,
    BOOLEAN case_insensitive);
__declspec(dllimport) void *MmLockPagableDataSection(const void *address);
__declspec(dllimport) void *MmLockPagableImageSection(const void *address);
__declspec(dllimport) void MmLockPagableSectionByHandle(void *handle);
__declspec(dllimport) void MmUnlockPagableImageSection(void *handle);
__declspec(dllimport) int _snwprintf(uint16_t *buffer, size_t count,
                                    const uint16_t *format, ...);

#pragma section("PAGEDATA", read, write)
__declspec(allocate("PAGEDATA")) static uint32_t lock_data[] = {1, 2};
static void *data_lock;

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
    if (data_lock) {
        MmUnlockPagableImageSection(data_lock);
        data_lock = 0;
    }
}
static void (*volatile relocation_anchor)(DRIVER_OBJECT *) = unload;

static const void *find_section_header(const uint8_t *base, const void *value)
{
    const uint8_t *pe = base + *(const uint32_t *)(base + 0x3c);
    uint16_t count = *(const uint16_t *)(pe + 6);
    const uint8_t *sections = pe + 0x18 + *(const uint16_t *)(pe + 0x14);
    uintptr_t rva = (uintptr_t)value - (uintptr_t)base;

    for (uint16_t index = 0; index < count; ++index) {
        const uint8_t *header = sections + index * 40;
        uint32_t vsize = *(const uint32_t *)(header + 8);
        uint32_t start = *(const uint32_t *)(header + 12);
        uint32_t raw_size = *(const uint32_t *)(header + 16);
        uint32_t length = vsize > raw_size ? vsize : raw_size;

        if (rva >= start && rva - start < length)
            return header;
    }
    return 0;
}

static NTSTATUS check_section_locks(DRIVER_OBJECT *driver)
{
    const void *expected_data = find_section_header(driver->image_base, lock_data);
    const void *expected_code = find_section_header(driver->image_base, unload);
    void *first = MmLockPagableDataSection(&lock_data[0]);
    void *second = MmLockPagableDataSection(&lock_data[1]);
    void *code = MmLockPagableImageSection(unload);

    if (!first || first != second || first != expected_data ||
        !code || code != expected_code || code == first) {
        if (first)
            MmUnlockPagableImageSection(first);
        if (second)
            MmUnlockPagableImageSection(second);
        if (code)
            MmUnlockPagableImageSection(code);
        return 0xc0010509U;
    }
    MmLockPagableSectionByHandle(first);
    MmUnlockPagableImageSection(first);
    MmUnlockPagableImageSection(second);
    MmUnlockPagableImageSection(code);
    MmLockPagableSectionByHandle((void *)1);
    MmUnlockPagableImageSection((void *)1);
    data_lock = first;
    return 0;
}

static unsigned int bit_count(ULONG_PTR value)
{
    unsigned int count = 0;
    while (value) {
        count += (unsigned int)(value & 1);
        value >>= 1;
    }
    return count;
}

static NTSTATUS check_wide_format(void)
{
    static const uint16_t format[] =
        u"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}";
    static const uint16_t expected[] = u"{12345678-0ABC-00DE-0102-0345060789EF}";
    uint16_t guid[40];
    uint16_t short_buffer[5];

    guid[39] = 0xabcd;
    if (_snwprintf(guid, 39, format, 0x12345678U, 0xabcU, 0xdeU,
                   1U, 2U, 3U, 0x45U, 6U, 7U, 0x89U, 0xefU) != 38 ||
        guid[39] != 0xabcd)
        return 0xc001050aU;
    for (size_t index = 0; index < sizeof(expected) / sizeof(expected[0]); ++index)
        if (guid[index] != expected[index])
            return 0xc001050bU;

    short_buffer[4] = 0xabcd;
    if (_snwprintf(short_buffer, 4, u"%04X", 0x1234U) != 4 ||
        short_buffer[0] != '1' || short_buffer[3] != '4' ||
        short_buffer[4] != 0xabcd)
        return 0xc001050cU;
    if (_snwprintf(short_buffer, 4, u"%05X", 0x1234U) != -1 ||
        short_buffer[0] != '0' || short_buffer[3] != '3' ||
        short_buffer[4] != 0xabcd)
        return 0xc001050dU;
    return 0;
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    static const uint16_t prefix_text[] = { 'D', 'r', 'i', 'v', 'e', 'r' };
    static const uint16_t lower_prefix[] = { 'd', 'r', 'i', 'v', 'e', 'r' };
    static const uint16_t name_text[] = {
        'D', 'r', 'i', 'v', 'e', 'r', 'F', 'r', 'a', 'm', 'e', 'w', 'o', 'r', 'k'
    };
    static const uint16_t other_text[] = { 'D', 'r', 'i', 'v', 'e', 's' };
    UNICODE_STRING prefix = { sizeof(prefix_text), sizeof(prefix_text), 0,
                              prefix_text };
    UNICODE_STRING lower = { sizeof(lower_prefix), sizeof(lower_prefix), 0,
                             lower_prefix };
    ULONG_PTR stack_low = 0, stack_high = 0;
    ULONG_PTR stack_marker = (ULONG_PTR)&stack_low;
    UNICODE_STRING name = { sizeof(name_text), sizeof(name_text), 0,
                            name_text };
    UNICODE_STRING other = { sizeof(other_text), sizeof(other_text), 0,
                             other_text };
    NTSTATUS status;
    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload)
        return 0xc0010501U;
    if (!IoIsWdmVersionAvailable(0, 0) ||
        !IoIsWdmVersionAvailable(5, 99) ||
        !IoIsWdmVersionAvailable(6, 0) ||
        IoIsWdmVersionAvailable(6, 1) ||
        IoIsWdmVersionAvailable(7, 0))
        return 0xc0010502U;
    if (!RtlPrefixUnicodeString(&prefix, &name, 0))
        return 0xc0010503U;
    if (!RtlPrefixUnicodeString(&lower, &name, 1))
        return 0xc0010506U;
    if (RtlPrefixUnicodeString(&prefix, &other, 0))
        return 0xc0010507U;
    if (!KeQueryActiveProcessors() ||
        bit_count(KeQueryActiveProcessors()) != KeQueryActiveProcessorCountEx(0))
        return 0xc0010504U;
    if (!KdRefreshDebuggerNotPresent())
        return 0xc0010505U;
    IoGetStackLimits(&stack_low, &stack_high);
    if (!stack_low || stack_high <= stack_low || stack_marker < stack_low ||
        stack_marker >= stack_high)
        return 0xc0010508U;
    status = check_wide_format();
    return status ? status : check_section_locks(driver);
}
