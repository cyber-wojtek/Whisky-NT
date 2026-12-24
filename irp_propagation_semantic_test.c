#include <stddef.h>
#include <stdint.h>

typedef int32_t NTSTATUS;
struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(void *);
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
static unsigned int access_faults;
static int tracking_fault_filter(struct exception_pointers *pointers)
{
    const struct exception_record *record = pointers->record;

    if (record->code != 0xc0000005 || record->count != 2 ||
        record->information[0] != 0 || record->information[1] != 8)
        return 0;
    ++access_faults;
    return 1;
}

struct track_context {
    uint16_t validation;
    uint16_t flags;
    void (*callback)(void *, void *, int64_t);
};

__declspec(dllimport) void *IoAllocateIrp(uint8_t, uint8_t);
__declspec(dllimport) void IoFreeIrp(void *);
__declspec(dllimport) void IoReuseIrp(void *, NTSTATUS);
__declspec(dllimport) NTSTATUS IoSetActivityIdIrp(void *, const uint8_t *);
__declspec(dllimport) NTSTATUS IoGetActivityIdIrp(void *, uint8_t *);
__declspec(dllimport) NTSTATUS IoPropagateIrpExtension(void *, void *, uint32_t);
__declspec(dllimport) NTSTATUS IoPropagateIrpExtensionEx(void *, void *, int64_t,
                                                         uint32_t);

static const uint8_t activity_id[16] = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
};
static void *mutate_extension;
static uint32_t callback_count;
static int equal_id(const uint8_t *left, const uint8_t *right)
{
    for (unsigned index = 0; index < 16; ++index)
        if (left[index] != right[index])
            return 0;
    return 1;
}
static void *callback_first;
static void *callback_second;
static int64_t callback_offset;

static void tracked_offset_callback(void *first, void *second, int64_t offset)
{
    callback_first = first;
    callback_second = second;
    callback_offset = offset;
    ++callback_count;
    if (mutate_extension)
        *(uint16_t *)((uint8_t *)mutate_extension + 2) &= (uint16_t)~0x40U;
}
static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_pointer)(void *) = unload;

static NTSTATUS check_propagation(void)
{
    void *source = IoAllocateIrp(1, 0);
    void *destination = IoAllocateIrp(1, 0);
    void *source_extension;
    void *destination_extension;
    uint8_t actual_id[16];
    uint32_t compact_code = 0x31415926;
    uint64_t expected_value;
    uint32_t sector_units = 8;
    uint64_t sector_value = 10;
    uint64_t trailing_value = 0x9988776655443322ULL;
    struct track_context tracking;
    uint8_t sector_context[0x18];
    NTSTATUS status;

    if (!source || !destination)
        return 0xc0010901U;

    ((uint8_t *)source)[0x47] |= 0x80;
    *(uint32_t *)((uint8_t *)source + 0xc8) = compact_code;
    status = IoPropagateIrpExtensionEx(source, destination, 0, 1);
    if (status || !(((uint8_t *)destination)[0x47] & 0x80) ||
        *(uint32_t *)((uint8_t *)destination + 0xc8) != compact_code) {
        IoFreeIrp(destination);
        IoFreeIrp(source);
        return 0xc0010902U;
    }

    status = IoSetActivityIdIrp(source, activity_id);
    source_extension = *(void **)((uint8_t *)source + 0xc8);
    if (status || !source_extension)
        goto fail_source;
    *(uint16_t *)((uint8_t *)source_extension + 2) |= 4;
    *(uint32_t *)((uint8_t *)source_extension + 4) = 0x27182818;
    status = IoPropagateIrpExtension(source, destination, 1);
    destination_extension = *(void **)((uint8_t *)destination + 0xc8);
    if (status || !destination_extension || !(((uint8_t *)destination)[0x47] & 0x80) ||
        *(uint32_t *)((uint8_t *)destination + 0xc8) != 0x27182818) {
        status = 0xc0010903U;
        goto fail_both;
    }

    status = IoPropagateIrpExtensionEx(source, destination, 0, 2);
    destination_extension = *(void **)((uint8_t *)destination + 0xc8);
    if (status || (((uint8_t *)destination)[0x47] & 0xc0) != 0x40 ||
        !destination_extension ||
        (*(uint16_t *)((uint8_t *)destination_extension + 2) & 5) != 5 ||
        *(uint32_t *)((uint8_t *)destination_extension + 4) != 0x27182818 ||
        IoGetActivityIdIrp(destination, actual_id) || !equal_id(actual_id, activity_id)) {
        status = 0xc0010904U;
        goto fail_both;
    }

    tracking.callback = tracked_offset_callback;
    *(uint16_t *)((uint8_t *)source_extension + 2) |= 0x20;
    *(void **)((uint8_t *)source_extension + 0x28) = &tracking;
    *(int64_t *)((uint8_t *)source_extension + 0x30) = 0x10000;
    status = IoPropagateIrpExtensionEx(source, destination, -0x2000, 4);
    destination_extension = *(void **)((uint8_t *)destination + 0xc8);
    if (status) {
        status = 0xc0010911U;
        goto fail_both;
    }
    if (callback_count != 1) {
        status = 0xc0010912U;
        goto fail_both;
    }
    if (callback_first != &tracking) {
        status = callback_first == (void *)(uintptr_t)-0x2000 ? 0xc0010918U
                 : callback_first == source                   ? 0xc0010919U
                 : callback_first == source_extension         ? 0xc001091aU
                                                              : 0xc0010913U;
        goto fail_both;
    }
    if (callback_second != &tracking) {
        status = 0xc0010914U;
        goto fail_both;
    }
    if (callback_offset != -0x2000) {
        status = 0xc0010915U;
        goto fail_both;
    }
    if (*(void **)((uint8_t *)destination_extension + 0x28) != &tracking) {
        status = 0xc0010916U;
        goto fail_both;
    }
    if (*(int64_t *)((uint8_t *)destination_extension + 0x30) != 0xe000) {
        status = 0xc0010917U;
        goto fail_both;
    }

    *(uint16_t *)((uint8_t *)source_extension + 2) |= 0x40;
    *(uint64_t *)((uint8_t *)source_extension + 0x10) = 0x76543210abcdef01ULL;
    status = IoPropagateIrpExtensionEx(source, destination, 0, 8);
    destination_extension = *(void **)((uint8_t *)destination + 0xc8);
    if (status ||
        *(uint64_t *)((uint8_t *)destination_extension + 0x10) != 0x76543210abcdef01ULL) {
        status = 0xc0010906U;
        goto fail_both;
    }

    *(uint64_t *)((uint8_t *)source_extension + 0x10) = 0x1111111122222222ULL;
    mutate_extension = source_extension;
    status = IoPropagateIrpExtensionEx(source, destination, -3, 4 | 8);
    mutate_extension = 0;
    if (status || callback_count != 2 || callback_offset != -3 ||
        (*(uint16_t *)((uint8_t *)source_extension + 2) & 0x40) ||
        *(uint64_t *)((uint8_t *)destination_extension + 0x10) != 0x76543210abcdef01ULL) {
        status = 0xc001091bU;
        goto fail_both;
    }

    *(uint16_t *)((uint8_t *)source_extension + 2) |= 0x100;
    *(uint64_t *)((uint8_t *)source_extension + 0x38) = 0x123456789abcdef0ULL;
    status = IoPropagateIrpExtensionEx(source, destination, 0, 0x20);
    destination_extension = *(void **)((uint8_t *)destination + 0xc8);
    if (status ||
        *(uint64_t *)((uint8_t *)destination_extension + 0x38) != 0x123456789abcdef0ULL) {
        status = 0xc0010907U;
        goto fail_both;
    }

    *(uint16_t *)((uint8_t *)source_extension + 2) |= 0x80;
    *(uint32_t *)(sector_context + 0x10) = sector_units;
    *(void **)((uint8_t *)source_extension + 0x30) = sector_context;
    *(uint64_t *)((uint8_t *)source_extension + 0x28) = sector_value;
    *(uint64_t *)((uint8_t *)source_extension + 0x30 + 8) = trailing_value;
    status = IoPropagateIrpExtensionEx(source, destination, 4096, 0x10);
    destination_extension = *(void **)((uint8_t *)destination + 0xc8);
    expected_value = sector_value + 1;
    if (status ||
        *(uint64_t *)((uint8_t *)destination_extension + 0x28) != expected_value ||
        *(void **)((uint8_t *)destination_extension + 0x30) != sector_context) {
        status = 0xc0010908U;
        goto fail_both;
    }

    *(uint64_t *)((uint8_t *)source_extension + 0x38) = 0x0fedcba987654321ULL;
    status = IoPropagateIrpExtensionEx(source, destination, 1, 0x10 | 0x20);
    if (status != 0xc000000dU ||
        *(uint64_t *)((uint8_t *)destination_extension + 0x38) != 0x123456789abcdef0ULL) {
        status = 0xc0010909U;
        goto fail_both;
    }
    *(void **)((uint8_t *)source_extension + 0x30) = 0;
    *(uint64_t *)((uint8_t *)source_extension + 0x28) = 10;
    status = IoPropagateIrpExtensionEx(source, destination, -3, 0x10);
    if (status || *(uint64_t *)((uint8_t *)destination_extension + 0x28) != 7 ||
        *(void **)((uint8_t *)destination_extension + 0x30)) {
        status = 0xc001091cU;
        goto fail_both;
    }
    status = IoPropagateIrpExtensionEx(source, 0, 0, 0x80000000U);
    if (status) {
        status = 0xc001091dU;
        goto fail_both;
    }
    {
        void *empty_source = IoAllocateIrp(1, 0);

        if (!empty_source) {
            status = 0xc001090aU;
            goto fail_both;
        }
        status = IoPropagateIrpExtensionEx(empty_source, 0, 0, 0xffffffffU);
        IoFreeIrp(empty_source);
        if (status) {
            status = 0xc001090bU;
            goto fail_both;
        }
    }
    *(void **)((uint8_t *)source_extension + 0x28) = 0;
    *(int64_t *)((uint8_t *)source_extension + 0x30) = 16;
    __try {
        IoPropagateIrpExtensionEx(source, destination, 2, 4);
    } __except (tracking_fault_filter(_exception_info())) {
    }
    if (access_faults != 1 ||
        !(*(uint16_t *)((uint8_t *)destination_extension + 2) & 0x20) ||
        *(void **)((uint8_t *)destination_extension + 0x28) ||
        *(int64_t *)((uint8_t *)destination_extension + 0x30) != 18) {
        status = 0xc001091fU;
        goto fail_both;
    }
    *(uint16_t *)((uint8_t *)destination_extension + 2) |= 0x20;
    *(void **)((uint8_t *)destination_extension + 0x28) = &tracking;
    IoReuseIrp(destination, 0);
    if (*(void **)((uint8_t *)destination_extension + 0x28) ||
        *(uint16_t *)((uint8_t *)destination_extension + 2) != 1) {
        status = 0xc001091eU;
        goto fail_both;
    }
    IoFreeIrp(destination);
    IoFreeIrp(source);
    return 0;

fail_both:
    IoFreeIrp(destination);
fail_source:
    IoFreeIrp(source);
    return status;
}

NTSTATUS DriverEntry(struct driver_object *driver, void *registry_path)
{
    (void)registry_path;
    driver->unload = unload_pointer;
    return check_propagation();
}
