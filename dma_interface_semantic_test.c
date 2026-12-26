#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;

#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bb)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009a)
#define STATUS_PENDING ((NTSTATUS)0x103)

struct description {
    uint32_t version;
    uint8_t flags[8];
    uint32_t bus_number, dma_channel;
    int32_t interface_type;
    uint32_t width, speed, maximum_length, port;
    uint32_t address_width, controller, request_line;
    uint64_t device_address;
};

struct adapter;
struct bus_interface {
    uint16_t size, version;
    void *context;
    void (*reference)(void *);
    void (*dereference)(void *);
    void *translate_bus_address;
    struct adapter *(*get_dma_adapter)(void *, const struct description *,
                                       uint32_t *);
    void *set_bus_data;
    void *get_bus_data;
};

struct adapter {
    uint16_t version, size;
    void *operations;
};

struct query {
    const uint8_t *guid;
    uint16_t size, version;
    struct bus_interface *interface;
    void *specific_data;
};

__declspec(dllimport) NTSTATUS IoReportDetectedDevice(
    void *, uint32_t, uint32_t, uint32_t, void *, void *, uint8_t, void **);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *, void *);
__declspec(dllimport) void IoDetachDevice(void *);
__declspec(dllimport) void IofCompleteRequest(void *, uint8_t);
__declspec(dllimport) struct adapter *IoGetDmaAdapter(
    void *, const struct description *, uint32_t *);

static const uint8_t bus_guid[16] = {
    0x80, 0x82, 0x6b, 0x49, 0x25, 0x6f, 0xd0, 0x11,
    0xbe, 0xaf, 0x08, 0x00, 0x2b, 0xe2, 0x09, 0x2f,
};
static struct adapter provider_adapter = { 1, sizeof(provider_adapter), 0 };
static volatile uintptr_t relocation = (uintptr_t)&provider_adapter;
static struct description input;
static void *pdo, *upper;
static uint32_t provider_refs, queries, calls, dereferences, errors;
static unsigned int mode;
static int removed;

static void reference(void *context)
{
    if (context != upper)
        ++errors;
    ++provider_refs;
}

static void dereference(void *context)
{
    if (context != upper || provider_refs != 1)
        ++errors;
    --provider_refs;
    ++dereferences;
}

static struct adapter *get_adapter(void *context,
                                   const struct description *description,
                                   uint32_t *registers)
{
    ++calls;
    if (context != upper || provider_refs != 1 ||
        description->maximum_length != input.maximum_length ||
        description->flags[0] != input.flags[0] ||
        description->interface_type != 5)
        ++errors;
    if (mode == 2 && description != &input)
        ++errors;
    if (mode == 3 && (description == &input || description->device_address))
        ++errors;
    if (mode == 4 && (description == &input ||
                      description->device_address != input.device_address))
        ++errors;
    if (mode == 5)
        return 0;
    if (mode == 8) {
        IoDetachDevice(pdo);
        IoDeleteDevice(upper);
        removed = 1;
        return 0;
    }
    *registers = 7;
    return &provider_adapter;
}

static NTSTATUS dispatch(void *device, void *opaque_irp)
{
    uint8_t *irp = opaque_irp;
    uint8_t *stack = *(uint8_t **)(irp + 0xb8);
    NTSTATUS status = *(NTSTATUS *)(irp + 0x30);
    int pending = mode == 7 && stack[1] == 8;

    if (stack[1] == 8) {
        struct query *parameters = (void *)(stack + 8);
        struct bus_interface *interface = parameters->interface;

        ++queries;
        if (device != upper || parameters->size != sizeof(*interface) ||
            parameters->version != 1 || parameters->specific_data ||
            interface->version != 1 || interface->size != sizeof(*interface) ||
            interface->context || interface->get_dma_adapter)
            ++errors;
        for (unsigned int index = 0; index < sizeof(bus_guid); ++index)
            if (parameters->guid[index] != bus_guid[index])
                ++errors;
        if (mode >= 2) {
            interface->context = device;
            interface->reference = reference;
            interface->dereference = dereference;
            if (mode != 6)
                interface->get_dma_adapter = get_adapter;
            reference(device);
            status = 0;
        } else {
            if (status != STATUS_NOT_SUPPORTED)
                ++errors;
            if (mode == 1)
                status = STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    *(NTSTATUS *)(irp + 0x30) = status;
    IofCompleteRequest(irp, 0);
    return pending ? STATUS_PENDING : status;
}

static void unload(void *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    uint32_t count = 0xfeedface;
    NTSTATUS status = (NTSTATUS)0xc0021701;

    (void)registry;
    if (!relocation || IoGetDmaAdapter(0, 0, &count) || count != 0xfeedface)
        return status;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    *(void **)((uint8_t *)driver + 0x70 + 0x1b * 8) = (void *)dispatch;
    if (IoReportDetectedDevice(driver, 5, 0, 0x70, 0, 0, 0, &pdo) ||
        IoCreateDevice(driver, 0, 0, 0x2a, 0, 0, &upper) ||
        !IoAttachDeviceToDeviceStack(upper, pdo))
        goto out;
    *(uint32_t *)((uint8_t *)upper + 0x30) &= ~0x80U;
    input.flags[0] = 1;
    input.maximum_length = 0x24000;
    input.device_address = 0x123456789ULL;

    for (mode = 0; mode < 9; ++mode) {
        struct adapter *result;
        int success = (mode >= 2 && mode <= 4) || mode == 7;

        input.version = mode == 4 ? 3 : 0;
        input.interface_type = mode == 3 ? -1 : mode == 4 ? 15 : 5;
        count = 0xfeedface;
        result = IoGetDmaAdapter(pdo, &input, &count);
        status = (NTSTATUS)(0xc0021710 + mode);
        if (errors || provider_refs || queries != mode + 1 ||
            dereferences != (mode >= 2 ? mode - 1 : 0) ||
            result != (success ? &provider_adapter : 0) ||
            count != (success ? 7 : 0xfeedface))
            goto out;
    }
    status = (NTSTATUS)0xc0021719;
    if (calls != 6 || !removed ||
        IoGetDmaAdapter(pdo, &input, &count) || count != 0xfeedface ||
        queries != 9 || dereferences != 7)
        goto out;
    status = 0;
out:
    if (upper && !removed) {
        if (pdo)
            IoDetachDevice(pdo);
        IoDeleteDevice(upper);
    }
    if (pdo)
        IoDeleteDevice(pdo);
    return status;
}
