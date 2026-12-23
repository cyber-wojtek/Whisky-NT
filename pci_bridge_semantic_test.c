// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
struct unicode_string { uint16_t length, capacity; uint16_t *buffer; };
struct relations { uint32_t count, reserved; void *objects[]; };
__declspec(dllimport) NTSTATUS IoGetDeviceObjectPointer(void *, uint32_t, void **, void **);
__declspec(dllimport) NTSTATUS IoCreateSymbolicLink(void *, void *);
__declspec(dllimport) NTSTATUS IoDeleteSymbolicLink(void *);
__declspec(dllimport) void *IoAllocateIrp(uint8_t, uint8_t);
__declspec(dllimport) void IoFreeIrp(void *);
__declspec(dllimport) NTSTATUS IofCallDriver(void *, void *);
__declspec(dllimport) NTSTATUS PoCallDriver(void *, void *);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);
__declspec(dllimport) uintptr_t ObfReferenceObject(void *);
__declspec(dllimport) void ObfDereferenceObject(void *);
__declspec(dllimport) uint32_t HalGetBusDataByOffset(uint32_t, uint32_t, uint32_t, void *, uint32_t, uint32_t);
__declspec(dllimport) void IoInvalidateDeviceRelations(void *, uint32_t);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

static _Alignas(8) uint8_t wait_event[24];
static volatile uint32_t visited;
static volatile uint8_t use_power_call;

static void delay(void)
{
    const int64_t timeout = -10000;
    KeWaitForSingleObject(wait_event, 0, 0, 0, &timeout);
}

static uint8_t *node_of(void *pdo)
{
    return *(uint8_t **)(*(uint8_t **)((uint8_t *)pdo + 0x138) + 0x28);
}

static NTSTATUS query(void *pdo, uint8_t minor, uint32_t argument,
                      void *buffer, uint32_t offset, uint32_t length,
                      uintptr_t *information)
{
    uint8_t *irp = IoAllocateIrp(*((uint8_t *)pdo + 0x4c), 0);
    if (!irp)
        return (NTSTATUS)0xc000009a;
    uint8_t *stack = *(uint8_t **)(irp + 0xb8) - 0x48;
    stack[0] = 0x1b;
    stack[1] = minor;
    *(uint32_t *)(stack + 8) = argument;
    *(void **)(stack + 0x10) = buffer;
    *(uint32_t *)(stack + 0x18) = offset;
    *(uint32_t *)(stack + 0x20) = length;
    if (minor == 9)
        *(void **)(stack + 8) = buffer;
    *(NTSTATUS *)(irp + 0x30) = (NTSTATUS)0xc00000bb;
    *(uintptr_t *)(irp + 0x38) = 0;
    NTSTATUS status = use_power_call ? PoCallDriver(pdo, irp) :
                       IofCallDriver(pdo, irp);
    use_power_call = 0;
    if (status != *(NTSTATUS *)(irp + 0x30))
        status = (NTSTATUS)0xc0020b01;
    *information = *(uintptr_t *)(irp + 0x38);
    IoFreeIrp(irp);
    return status;
}

static void free_relations(struct relations *relations)
{
    if (!relations)
        return;
    for (uint32_t index = 0; index < relations->count; ++index)
        ObfDereferenceObject(relations->objects[index]);
    ExFreePoolWithTag(relations, 0);
}

static NTSTATUS verify_bus(void *bus, unsigned depth)
{
    uintptr_t information;
    NTSTATUS status;
    struct relations *first = 0, *second = 0;
    if (depth > 16)
        return (NTSTATUS)0xc0020b02;
    status = query(bus, 7, 0, 0, 0, 0, &information);
    if (status)
        return status;
    first = (void *)information;
    status = query(bus, 7, 0, 0, 0, 0, &information);
    if (status)
        goto done;
    second = (void *)information;
    if (!first || !second || first->count != second->count || first->count > 256) {
        status = (NTSTATUS)0xc0020b03;
        goto done;
    }
    for (uint32_t index = 0; index < first->count; ++index) {
        void *pdo = first->objects[index];
        uint8_t *node = node_of(pdo);
        if (second->objects[index] != pdo || !node ||
            *(void **)(node + 0x10) != node_of(bus)) {
            status = (NTSTATUS)0xc0020b04;
            goto done;
        }
        for (unsigned retry = 0; retry < 2000 && *(uint32_t *)(node + 0x12c) != 0x308; ++retry)
            delay();
        if (*(uint32_t *)(node + 0x12c) != 0x308) {
            status = (NTSTATUS)0xc0020b05;
            goto done;
        }
        status = query(pdo, 0x15, 0, 0, 0, 0, &information);
        if (status)
            goto done;
        uint32_t bus_number = *(uint32_t *)((uint8_t *)information + 20);
        if (*(uint32_t *)((uint8_t *)information + 16) != 5)
            status = (NTSTATUS)0xc0020b06;
        ExFreePoolWithTag((void *)information, 0);
        if (status)
            goto done;
        uint32_t address = 0;
        for (uint32_t type = 0; type < 4; ++type) {
            status = query(pdo, 0x13, type, 0, 0, 0, &information);
            if (status)
                goto done;
            uint16_t *id = (void *)information;
            unsigned chars = 0;
            while (chars < 128 && id[chars])
                ++chars;
            if (chars == 128 || !chars ||
                ((type == 1 || type == 2) && id[chars + 1]))
                status = (NTSTATUS)0xc0020b07;
            if (type == 3 && chars == 12) {
                unsigned digit[3] = { 0, 0, 0 };
                const unsigned positions[3] = { 8, 9, 11 };
                for (unsigned part = 0; part < 3; ++part) {
                    uint16_t character = id[positions[part]];
                    digit[part] = character <= '9' ? character - '0' : character - 'A' + 10;
                }
                address = (digit[0] * 16 + digit[1]) | (digit[2] << 5);
            }
            ExFreePoolWithTag((void *)information, 0);
            if (status)
                goto done;
        }
        uint32_t physical = 0, bridged = 0;
        if (HalGetBusDataByOffset(4, bus_number, address, &physical, 0, 4) != 4 ||
            query(pdo, 0x0f, 0, &bridged, 0, 4, &information) ||
            information != 4 || physical != bridged || physical == UINT32_MAX) {
            status = (NTSTATUS)0xc0020b08;
            goto done;
        }
        _Alignas(8) uint8_t capabilities[72];
        for (unsigned byte = 0; byte < sizeof(capabilities); ++byte)
            capabilities[byte] = 0xa5;
        *(uint16_t *)capabilities = 64;
        *(uint16_t *)(capabilities + 2) = 1;
        if (query(pdo, 9, 0, capabilities, 0, 0, &information) ||
            information || *(uint16_t *)capabilities != 64 ||
            *(uint16_t *)(capabilities + 2) != 1 ||
            *(uint32_t *)(capabilities + 8) != ((address & 31) << 16 | (address >> 5)) ||
            *(uint64_t *)(capabilities + 64) != UINT64_C(0xa5a5a5a5a5a5a5a5)) {
            status = (NTSTATUS)0xc0020b0a;
            goto done;
        }
        *(uint16_t *)capabilities = 63;
        if (query(pdo, 9, 0, capabilities, 0, 0, &information) != (NTSTATUS)0xc000000d ||
            *(uint16_t *)capabilities != 63 ||
            query(pdo, 0x0f, 1, &bridged, 0, 4, &information) != (NTSTATUS)0xc00000bb ||
            information || query(pdo, 0x0f, 0, &bridged, 4096, 4, &information) !=
            (NTSTATUS)0xc0000001 || information) {
            status = (NTSTATUS)0xc0020b0b;
            goto done;
        }
        if (query(pdo, 0x10, 0, &physical, 0, 4, &information) != (NTSTATUS)0xc0000022 ||
            information || query(pdo, 0x0a, 0, 0, 0, 0, &information) || information ||
            query(pdo, 0x0b, 0, 0, 0, 0, &information) || information) {
            status = (NTSTATUS)0xc0020b09;
            goto done;
        }
        ++visited;
        status = verify_bus(pdo, depth + 1);
        if (status)
            goto done;
    }
done:
    free_relations(second);
    free_relations(first);
    return status;
}

static void unload(void *driver) { (void)driver; }

NTSTATUS DriverEntry(void *driver, void *registry)
{
    static uint16_t text[] = u"\\Device\\WhiskyLinuxPci";
    struct unicode_string name = { sizeof(text) - 2, sizeof(text), text };
    void *file = 0, *bus = 0;
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    KeInitializeEvent(wait_event, 0, 0);
    NTSTATUS status = IoGetDeviceObjectPointer(&name, 0x80, &file, &bus);
    if (status)
        return status;
    static uint16_t alias_text[] = u"\\DosDevices\\GLOBAL\\WhiskyBridgeTest";
    static uint16_t *paths[] = {
        u"\\GLOBAL??\\WhiskyBridgeTest",
        u"\\??\\WhiskyBridgeTest",
        u"\\DosDevices\\WhiskyBridgeTest",
        u"\\??\\GLOBALROOT\\Device\\WhiskyLinuxPci",
        u"\\GLOBAL??\\GLOBALROOT\\Device\\WhiskyLinuxPci",
    };
    struct unicode_string alias = { sizeof(alias_text) - 2, sizeof(alias_text), alias_text };
    status = IoCreateSymbolicLink(&alias, &name);
    for (unsigned path = 0; !status && path < sizeof(paths) / sizeof(paths[0]); ++path) {
        uint16_t chars = 0;
        void *opened_file = 0, *opened_device = 0;
        while (paths[path][chars])
            ++chars;
        struct unicode_string candidate = { chars * 2, (chars + 1) * 2, paths[path] };
        status = IoGetDeviceObjectPointer(&candidate, 0x80, &opened_file, &opened_device);
        if (!status && opened_device != bus)
            status = (NTSTATUS)0xc0020b0c;
        if (opened_file)
            ObfDereferenceObject(opened_file);
    }
    NTSTATUS delete_status = IoDeleteSymbolicLink(&alias);
    if (!status)
        status = delete_status;
    for (unsigned repeat = 0; repeat < 8 && !status; ++repeat) {
        IoInvalidateDeviceRelations(bus, 0);
        use_power_call = 1;
        status = verify_bus(bus, 0);
    }
    DbgPrintEx(77, 0, "PCI bridge fixture status=%08x visited=%u\n", status, visited);
    ObfDereferenceObject(file);
    return status;
}
