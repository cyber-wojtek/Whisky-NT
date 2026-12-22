#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
#ifndef WHISKY_PNP_ID_MODE
#define WHISKY_PNP_ID_MODE 0
#endif
__declspec(dllimport) NTSTATUS IoReportDetectedDevice(
    void *, uint32_t, uint32_t, uint32_t, void *, void *, uint8_t, void **);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *, void *);
__declspec(dllimport) void IoDetachDevice(void *);
__declspec(dllimport) void IoInvalidateDeviceRelations(void *, uint32_t);
__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, uint64_t, uint32_t);
__declspec(dllimport) uintptr_t ObfReferenceObject(void *);
__declspec(dllimport) void ObfDereferenceObject(void *);
__declspec(dllimport) void IofCompleteRequest(void *, uint8_t);
__declspec(dllimport) void *KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) NTSTATUS PoDirectedDripsSetDeviceFlags(void *, uint32_t);
__declspec(dllimport) NTSTATUS PoDirectedDripsClearDeviceFlags(void *, uint32_t);
__declspec(dllimport) NTSTATUS ZwPowerInformation(
    uint32_t, const void *, uint32_t, void *, uint32_t);
__declspec(dllimport) NTSTATUS IoOpenDeviceRegistryKey(void *, uint32_t, uint32_t, uintptr_t *);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(uintptr_t, const void *, uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) NTSTATUS ZwSetValueKey(uintptr_t, const void *, uint32_t, uint32_t, const void *, uint32_t);
__declspec(dllimport) NTSTATUS ZwClose(uintptr_t);

struct unicode_string { uint16_t length, capacity; const uint16_t *buffer; };

static void *parent_pdo;
static void *parent_fdo;
static void *child_pdo;
static volatile uintptr_t relocation_anchor = (uintptr_t)&child_pdo;
static volatile uint32_t query_count;
static volatile uint32_t query_mode;
static volatile uint32_t identity_count;
static volatile uint32_t removal_count;
static _Alignas(8) uint8_t delay_event[0x18];

static void copy_bytes(void *dst, const void *src, size_t length)
{
    uint8_t *to = dst;
    const uint8_t *from = src;
    for (size_t index = 0; index < length; ++index)
        to[index] = from[index];
}

static void delay(void)
{
    const int64_t timeout = -10000;
    KeWaitForSingleObject(delay_event, 0, 0, 0, &timeout);
}

static void *node_pointer(void *device)
{
    void *extension = *(void **)((uint8_t *)device + 0x138);
    return *(void **)((uint8_t *)extension + 0x28);
}

static NTSTATUS query_value(uintptr_t key, const uint16_t *name, void *output,
                             uint32_t capacity, uint32_t *length)
{
    uint16_t chars = 0;
    while (name[chars])
        ++chars;
    struct unicode_string text = { chars * 2, (chars + 1) * 2, name };
    return ZwQueryValueKey(key, &text, 2, output, capacity, length);
}

static int prepare_parent_identity(void)
{
    uintptr_t key = 0;
    NTSTATUS status = 0;
    if (WHISKY_PNP_ID_MODE < 2)
        return 1;
    if (IoOpenDeviceRegistryKey(parent_pdo, 1, 0x2001f, &key))
        return 0;
    static const uint16_t prefix_name[] = u"ParentIdPrefix";
    static const uint16_t prefix[] = u"persisted";
    struct unicode_string name = { sizeof(prefix_name) - 2, sizeof(prefix_name), prefix_name };
    status = ZwSetValueKey(key, &name, 0, 1, prefix, sizeof(prefix));
    if (!status && WHISKY_PNP_ID_MODE == 3) {
        static const uint16_t unique_name[] = u"UniqueParentID";
        const uint32_t unique = 0x1357;
        name.length = sizeof(unique_name) - 2;
        name.capacity = sizeof(unique_name);
        name.buffer = unique_name;
        status = ZwSetValueKey(key, &name, 0, 4, &unique, sizeof(unique));
    }
    ZwClose(key);
    return status == 0;
}

static int verify_instance(void *node)
{
    struct unicode_string *instance = (void *)((uint8_t *)node + 0x28);
    static const uint16_t expected[] = u"WHISKY\\BUS\\";
    if (!instance->buffer || instance->length < sizeof(expected))
        return 0;
    for (unsigned index = 0; index < sizeof(expected) / 2 - 1; ++index)
        if (instance->buffer[index] != expected[index])
            return 0;
    const uint16_t *suffix = instance->buffer + sizeof(expected) / 2 - 1;
    static const uint16_t unique[] = u"0";
    static const uint16_t persisted[] = u"persisted&0";
    static const uint16_t legacy[] = u"1357&0";
    const uint16_t *expected_suffix = WHISKY_PNP_ID_MODE == 1 ? unique :
        WHISKY_PNP_ID_MODE == 2 ? persisted : legacy;
    if (WHISKY_PNP_ID_MODE) {
        unsigned index = 0;
        do {
            if (suffix[index] != expected_suffix[index])
                return 0;
        } while (expected_suffix[index++]);
    }
    uintptr_t key = 0;
    _Alignas(8) uint8_t data[256];
    uint32_t length = 0;
    if (IoOpenDeviceRegistryKey(child_pdo, 1, 0x20019, &key))
        return 0;
    NTSTATUS status = query_value(key, u"HardwareID", data, sizeof(data), &length);
    if (!status && (*(uint32_t *)(data + 4) != 7 ||
        *(uint32_t *)(data + 8) != sizeof(u"WHISKY\\BUS\0") ||
        *(uint16_t *)(data + length - 2)))
        status = (NTSTATUS)0xc002030a;
    if (!status)
        status = query_value(key, u"Capabilities", data, sizeof(data), &length);
    if (!status && (*(uint32_t *)(data + 4) != 4 ||
        *(uint32_t *)(data + 8) != 4 ||
        *(uint32_t *)(data + 12) != (WHISKY_PNP_ID_MODE == 1 ? 0x10U : 0)))
        status = (NTSTATUS)0xc002030b;
    ZwClose(key);
    return status == 0 && instance->buffer[instance->length / 2 - 1] == '0';
}

static int verify_directed_drips(void *node)
{
    volatile uint32_t *flags = (uint32_t *)((uint8_t *)node + 0x2f8);
    volatile uint32_t *cached = (uint32_t *)((uint8_t *)node + 0x2fc);
    struct {
        uint32_t type;
        uint32_t version;
        void *pdo;
        uint32_t flags;
        uint32_t padding;
        uint64_t extra;
    } request = {0x3a, UINT32_MAX, child_pdo, 0x15, 0, UINT64_MAX};
    uint64_t output = UINT64_MAX;
    const NTSTATUS invalid = (NTSTATUS)0xc000000d;

    if (*flags || *cached || PoDirectedDripsSetDeviceFlags(0, 0) != invalid ||
        PoDirectedDripsClearDeviceFlags(0, 0) != invalid ||
        PoDirectedDripsSetDeviceFlags(parent_fdo, 1) != invalid ||
        PoDirectedDripsClearDeviceFlags(parent_fdo, 1) != invalid)
        return 0;
    /* Internal bits are owned by the power manager. Public masks must leave
     * them and the adjacent cached-flags field untouched. */
    *flags = 0x80000000;
    *cached = 0x12345678;
    for (unsigned bit = 0; bit < 6; ++bit) {
        uint32_t mask = 1U << bit;
        if (PoDirectedDripsSetDeviceFlags(child_pdo, mask) ||
            *flags != (0x80000000 | mask) ||
            PoDirectedDripsSetDeviceFlags(child_pdo, mask) ||
            PoDirectedDripsSetDeviceFlags(child_pdo, 0x40 | mask) != invalid ||
            *flags != (0x80000000 | mask) ||
            PoDirectedDripsClearDeviceFlags(child_pdo, 0x80000000) != invalid ||
            PoDirectedDripsClearDeviceFlags(child_pdo, mask) ||
            PoDirectedDripsClearDeviceFlags(child_pdo, mask) ||
            *flags != 0x80000000)
            return 0;
    }
    if (PoDirectedDripsSetDeviceFlags(child_pdo, 0) ||
        PoDirectedDripsClearDeviceFlags(child_pdo, 0) ||
        ZwPowerInformation(0x57, &request, 0x17, 0, 0) != invalid ||
        *flags != 0x80000000 ||
        ZwPowerInformation(0x57, &request, sizeof(request), &output, 1) ||
        output != UINT64_MAX || *flags != 0x80000015)
        return 0;
    request.type = 0x3b;
    request.flags = 0x40;
    if (ZwPowerInformation(0x57, &request, 0x18, 0, 0) != invalid ||
        *flags != 0x80000015)
        return 0;
    request.flags = 0x15;
    if (ZwPowerInformation(0x57, &request, 0x18, 0, 0) ||
        *flags != 0x80000000 || *cached != 0x12345678 ||
        *(uint32_t *)((uint8_t *)node_pointer(parent_pdo) + 0x2f8))
        return 0;
    *flags = 0;
    *cached = 0;
    return 1;
}

static NTSTATUS dispatch(void *device, void *irp)
{
    uint8_t *stack = *(uint8_t **)((uint8_t *)irp + 0xb8);
    NTSTATUS status = (NTSTATUS)0xc00000bb;
    void *information = 0;
    uint8_t minor = stack[1];
    if (stack[0] == 0x1b && device == parent_fdo && minor == 7) {
        struct relations {
            uint32_t count;
            uint32_t padding;
            void *objects[1];
        } *relations = ExAllocatePoolWithTag(1, sizeof(*relations), 0x526e7050);
        if (!relations)
            status = (NTSTATUS)0xc000009a;
        else {
            uint32_t mode = query_mode;
            relations->count = mode == 2 ? 0 : mode == 3 ? UINT32_MAX : 1;
            relations->padding = 0;
            relations->objects[0] = child_pdo;
            if (mode != 2)
                ObfReferenceObject(child_pdo);
            information = relations;
            status = mode == 1 ? (NTSTATUS)0xc0000001 : 0;
        }
        ++query_count;
    } else if (stack[0] == 0x1b && device == child_pdo && minor == 9 &&
               WHISKY_PNP_ID_MODE == 1) {
        uint8_t *capabilities = *(void **)(stack + 8);
        if (*(uint16_t *)capabilities != 64 ||
            *(uint16_t *)(capabilities + 2) != 1 ||
            *(uint32_t *)(capabilities + 8) != UINT32_MAX ||
            *(uint32_t *)(capabilities + 12) != UINT32_MAX)
            status = (NTSTATUS)0xc002030c;
        else {
            *(uint32_t *)(capabilities + 4) = 0x40;
            status = 0;
        }
    } else if (stack[0] == 0x1b && device == child_pdo && minor == 0x13) {
        static const uint16_t device_id[] = {'W','H','I','S','K','Y','\\','B','U','S',0};
        static const uint16_t hardware_ids[] = {'W','H','I','S','K','Y','\\','B','U','S',0,0};
        static const uint16_t instance[] = {'0',0};
        static const uint16_t compatible[] = {0,0};
        uint32_t type = *(uint32_t *)(stack + 8);
        const void *value;
        size_t length;
        if (type == 0) { value = device_id; length = sizeof(device_id); }
        else if (type == 1) { value = hardware_ids; length = sizeof(hardware_ids); }
        else if (type == 2) { value = compatible; length = sizeof(compatible); }
        else { value = instance; length = sizeof(instance); }
        information = ExAllocatePoolWithTag(1, length, 0x496e7050);
        status = information ? 0 : (NTSTATUS)0xc000009a;
        if (information)
            copy_bytes(information, value, length);
        ++identity_count;
    } else if (stack[0] == 0x1b && device == child_pdo && minor == 2) {
        status = 0;
    }
    *(void **)((uint8_t *)irp + 0x38) = information;
    *(NTSTATUS *)((uint8_t *)irp + 0x30) = status;
    IofCompleteRequest(irp, 0);
    if (device == child_pdo && minor == 2) {
        IoDeleteDevice(device);
        ++removal_count;
    }
    return status;
}

static void unload(void *driver)
{
    (void)driver;
    if (parent_fdo) {
        IoDetachDevice(parent_pdo);
        IoDeleteDevice(parent_fdo);
        parent_fdo = 0;
    }
    if (parent_pdo) {
        IoDeleteDevice(parent_pdo);
        parent_pdo = 0;
    }
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    (void)registry;
    if (relocation_anchor != (uintptr_t)&child_pdo)
        return (NTSTATUS)0xc0020307;
    *(void **)((uint8_t *)driver + 0x70 + 0x1b * 8) = (void *)dispatch;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    KeInitializeEvent(delay_event, 0, 0);
    if (IoReportDetectedDevice(driver, 0, 0, 0x70, 0, 0, 0, &parent_pdo) ||
        IoCreateDevice(driver, 0, 0, 0x2a, 0, 0, &parent_fdo) ||
        !IoAttachDeviceToDeviceStack(parent_fdo, parent_pdo) ||
        IoCreateDevice(driver, 0, 0, 0x2a, 0, 0, &child_pdo))
        return (NTSTATUS)0xc0020300;
    *(uint32_t *)((uint8_t *)parent_fdo + 0x30) &= ~0x80U;
    if (!prepare_parent_identity())
        return (NTSTATUS)0xc002030d;
    uintptr_t references = ObfReferenceObject(child_pdo) + 1;
    ObfDereferenceObject(child_pdo);
    IoInvalidateDeviceRelations(parent_pdo, 0);
    for (unsigned retry = 0; retry < 2000; ++retry) {
        uintptr_t current = ObfReferenceObject(child_pdo);
        ObfDereferenceObject(child_pdo);
        if (identity_count == 4 && node_pointer(child_pdo) &&
            *(uint32_t *)((uint8_t *)node_pointer(child_pdo) + 0x12c) == 0x302 &&
            current == references)
            break;
        delay();
    }
    void *node = node_pointer(child_pdo);
    if (identity_count != 4 || !node)
        return (NTSTATUS)0xc0020301;
    uint8_t *parent_node = node_pointer(parent_pdo);
    if ((*(uint32_t *)((uint8_t *)child_pdo + 0x30) & 0x80U) ||
        *(void **)((uint8_t *)node + 0x20) != child_pdo ||
        *(void **)((uint8_t *)node + 0x10) != parent_node ||
        *(void **)(parent_node + 8) != node ||
        *(void **)(parent_node + 0x18) != node || *(void **)node ||
        *(uint32_t *)((uint8_t *)node + 0x98) !=
            *(uint32_t *)(parent_node + 0x98) + 1 ||
        *(uint32_t *)((uint8_t *)node + 0x12c) != 0x302 ||
        *(uint32_t *)((uint8_t *)node + 0x1c0) != UINT32_MAX ||
        *(uint16_t *)((uint8_t *)node + 0x1d0) != UINT16_MAX ||
        *(void **)((uint8_t *)node + 0x1e8) != (uint8_t *)node + 0x1e8 ||
        !verify_directed_drips(node) || !verify_instance(node))
        return (NTSTATUS)0xc0020308;
    for (unsigned mode = 0; mode < 4; ++mode) {
        if (mode == 2)
            continue;
        query_mode = mode;
        uint32_t prior = query_count;
        IoInvalidateDeviceRelations(parent_pdo, 0);
        uintptr_t after = 0;
        for (unsigned retry = 0; retry < 2000; ++retry) {
            after = ObfReferenceObject(child_pdo);
            ObfDereferenceObject(child_pdo);
            if (query_count != prior && after == references)
                break;
            delay();
        }
        if (query_count == prior || after != references ||
            node_pointer(child_pdo) != node || identity_count != 4 || removal_count)
            return (NTSTATUS)(0xc0020302 + mode);
    }
    query_mode = 2;
    IoInvalidateDeviceRelations(parent_pdo, 0);
    for (unsigned retry = 0; retry < 2000 && !removal_count; ++retry)
        delay();
    if (removal_count != 1)
        return (NTSTATUS)0xc0020306;
    if (*(void **)(parent_node + 8) || *(void **)(parent_node + 0x18))
        return (NTSTATUS)0xc0020309;
    child_pdo = 0;
    unload(driver);
    return 0;
}
