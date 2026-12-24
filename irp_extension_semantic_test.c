#include <stdint.h>
typedef int32_t NTSTATUS;
struct driver_object {
    uint8_t pad[0x68];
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
__declspec(dllimport) void *IoAllocateIrp(uint8_t, uint8_t);
__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, size_t, uint32_t);
__declspec(dllimport) void ExFreePool(void *);
__declspec(dllimport) void IoFreeIrp(void *);
__declspec(dllimport) void IoInitializeIrp(void *, uint16_t, uint8_t);
__declspec(dllimport) void IoReuseIrp(void *, NTSTATUS);
__declspec(dllimport) NTSTATUS IoGetActivityIdIrp(void *, uint8_t *);
__declspec(dllimport) NTSTATUS IoSetActivityIdIrp(void *, const uint8_t *);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void *KeGetCurrentThread(void);
static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile anchor)(void *) = unload;
static const uint8_t first_activity_id[16] = {1, 2,  3,  4,  5,  6,  7,  8,
                                              9, 10, 11, 12, 13, 14, 15, 16};
static const uint8_t second_activity_id[16] = {16, 15, 14, 13, 12, 11, 10, 9,
                                               8,  7,  6,  5,  4,  3,  2,  1};
static volatile unsigned faults, expected_write;
static volatile uintptr_t expected_address;
static int filter(struct exception_pointers *p)
{
    struct exception_record *record = p->record;
    if (record->code != 0xc0000005 || record->count != 2 ||
        record->information[0] != expected_write ||
        record->information[1] != expected_address)
        return 0;
    ++faults;
    return 1;
}
static int equal(const uint8_t *x, const uint8_t *y)
{
    for (unsigned i = 0; i < 16; i++)
        if (x[i] != y[i])
            return 0;
    return 1;
}
NTSTATUS DriverEntry(struct driver_object *driver, void *registry_path)
{
    uint8_t actual_id[16] = {0};
    void *irp, *extension;
    NTSTATUS status;
    (void)registry_path;
    driver->unload = anchor;
    if (KeGetCurrentIrql())
        return 0xc0010801U;
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc0010802U;
    extension = *(void **)((uint8_t *)irp + 0xc8);
    if (extension || (((uint8_t *)irp)[0x47] & 0xc0)) {
        IoFreeIrp(irp);
        return 0xc0010803U;
    }
    if (IoGetActivityIdIrp(irp, (uint8_t *)(uintptr_t)0x100000000000ULL) != 0xc0000225U) {
        IoFreeIrp(irp);
        return 0xc0010804U;
    }
    if (IoSetActivityIdIrp(irp, first_activity_id)) {
        IoFreeIrp(irp);
        return 0xc0010805U;
    }
    extension = *(void **)((uint8_t *)irp + 0xc8);
    if (!extension || (((uint8_t *)irp)[0x47] & 0xc0) != 0x40 ||
        *(uint16_t *)extension != 1 || *(uint16_t *)((uint8_t *)extension + 2) != 1) {
        IoFreeIrp(irp);
        return 0xc0010806U;
    }
    expected_write = 0;
    expected_address = 0x100000000000ULL;
    __try {
        IoSetActivityIdIrp(irp, (void *)expected_address);
    } __except (filter(_exception_info())) {
    }
    if (faults != 1 || *(void **)((uint8_t *)irp + 0xc8) != extension ||
        *(uint16_t *)((uint8_t *)extension + 2) != 1 ||
        IoGetActivityIdIrp(irp, actual_id) || !equal(actual_id, first_activity_id)) {
        IoFreeIrp(irp);
        return 0xc0010807U;
    }
    IoReuseIrp(irp, 0);
    if (*(void **)((uint8_t *)irp + 0xc8) != extension ||
        IoGetActivityIdIrp(irp, actual_id) || !equal(actual_id, first_activity_id)) {
        IoFreeIrp(irp);
        return 0xc0010808U;
    }
    IoReuseIrp(irp, 0);
    if (*(void **)((uint8_t *)irp + 0xc8) != extension ||
        IoGetActivityIdIrp(irp, actual_id) || !equal(actual_id, first_activity_id)) {
        IoFreeIrp(irp);
        return 0xc0010809U;
    }
    IoFreeIrp(irp);
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc001080aU;
    ((uint8_t *)irp)[0x47] |= 0x80;
    *(uint32_t *)((uint8_t *)irp + 0xc8) = 0x12345678;
    if (IoSetActivityIdIrp(irp, second_activity_id)) {
        IoFreeIrp(irp);
        return 0xc001080bU;
    }
    extension = *(void **)((uint8_t *)irp + 0xc8);
    if (!extension || (((uint8_t *)irp)[0x47] & 0xc0) != 0x40 ||
        *(uint16_t *)((uint8_t *)extension + 2) != 5 ||
        *(uint32_t *)((uint8_t *)extension + 4) != 0x12345678 ||
        IoGetActivityIdIrp(irp, actual_id) || !equal(actual_id, second_activity_id)) {
        IoFreeIrp(irp);
        return 0xc001080cU;
    }
    IoFreeIrp(irp);
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc001080dU;
    *(void **)((uint8_t *)irp + 0x98) = 0;
    if (IoSetActivityIdIrp(irp, 0) != 0xc00000bbU || *(void **)((uint8_t *)irp + 0xc8) ||
        (((uint8_t *)irp)[0x47] & 0x40)) {
        IoFreeIrp(irp);
        return 0xc001080eU;
    }
    IoFreeIrp(irp);
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc001080fU;
    if (IoSetActivityIdIrp(irp, first_activity_id)) {
        IoFreeIrp(irp);
        return 0xc0010811U;
    }
    *(void **)((uint8_t *)irp + 0x98) = KeGetCurrentThread();
    expected_write = 1;
    expected_address = 0x100000000000ULL;
    __try {
        IoGetActivityIdIrp(irp, (void *)expected_address);
    } __except (filter(_exception_info())) {
    }
    extension = *(void **)((uint8_t *)irp + 0xc8);
    if (faults != 2 || !extension || *(uint16_t *)((uint8_t *)extension + 2) != 1) {
        IoFreeIrp(irp);
        return 0xc0010810U;
    }
    IoFreeIrp(irp);
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc0010812U;
    extension = ExAllocatePoolWithTag(0x200, 0x50, 0x71526850);
    if (!extension) {
        IoFreeIrp(irp);
        return 0xc0010813U;
    }
    *(uint16_t *)extension = 0;
    *(uint16_t *)((uint8_t *)extension + 2) = 4;
    *(void **)((uint8_t *)irp + 0xc8) = extension;
    if (IoSetActivityIdIrp(irp, first_activity_id) || (((uint8_t *)irp)[0x47] & 0x40) ||
        *(uint16_t *)((uint8_t *)extension + 2) != 5 ||
        IoGetActivityIdIrp(irp, actual_id) || !equal(actual_id, first_activity_id)) {
        *(void **)((uint8_t *)irp + 0xc8) = 0;
        ExFreePool(extension);
        IoFreeIrp(irp);
        return 0xc0010814U;
    }
    *(void **)((uint8_t *)irp + 0x98) = 0;
    if (IoSetActivityIdIrp(irp, 0) != 0xc00000bbU ||
        *(void **)((uint8_t *)irp + 0xc8) != extension ||
        *(uint16_t *)((uint8_t *)extension + 2) != 4 || (((uint8_t *)irp)[0x47] & 0x40)) {
        *(void **)((uint8_t *)irp + 0xc8) = 0;
        ExFreePool(extension);
        IoFreeIrp(irp);
        return 0xc0010815U;
    }
    *(void **)((uint8_t *)irp + 0xc8) = 0;
    ExFreePool(extension);
    IoFreeIrp(irp);
    irp = ExAllocatePoolWithTag(0x200, 0x118, 0x74526850);
    if (!irp)
        return 0xc0010816U;
    IoInitializeIrp(irp, 0x118, 1);
    if (IoSetActivityIdIrp(irp, first_activity_id)) {
        IoFreeIrp(irp);
        ExFreePool(irp);
        return 0xc0010817U;
    }
    IoFreeIrp(irp);
    if (*(void **)((uint8_t *)irp + 0xc8) || (((uint8_t *)irp)[0x47] & 0x40) ||
        *(uint16_t *)irp) {
        ExFreePool(irp);
        return 0xc0010818U;
    }
    ExFreePool(irp);
    return 0;
}
