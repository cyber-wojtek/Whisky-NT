#include <stdint.h>

typedef uint32_t NTSTATUS;
typedef struct {
    uint32_t size;
    uint32_t provider_id;
    uint32_t version;
    uint32_t linkage;
    uint64_t timestamp;
    uint8_t guid[16];
    uint32_t client_context;
    uint32_t flags;
} WNODE_HEADER;

typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, uint64_t, uint32_t);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    DRIVER_OBJECT *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) NTSTATUS IoWMIRegistrationControl(void *, uint32_t);
__declspec(dllimport) uint32_t IoWMIDeviceObjectToProviderId(void *);
__declspec(dllimport) NTSTATUS IoWMIWriteEvent(void *);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) NTSTATUS WmiFireEvent(
    void *, const uint8_t *, uint32_t, uint32_t, void *);

static const uint8_t event_guid[16] = {
    0x6c, 0x8e, 0x7a, 0x92, 0x2d, 0x58, 0x43, 0x45,
    0x99, 0x28, 0x75, 0x31, 0x4a, 0x4b, 0x06, 0xdd,
};
static const uint8_t *volatile relocation = event_guid;
static const uint32_t pool_tag = 0x54696d57;
static void *unload_device;

static WNODE_HEADER *allocate_event(uint32_t provider_id, uint32_t flags)
{
    WNODE_HEADER *event = ExAllocatePoolWithTag(0x200, sizeof(*event), pool_tag);

    if (event) {
        __builtin_memset(event, 0, sizeof(*event));
        event->size = sizeof(*event);
        event->provider_id = provider_id;
        event->version = 3;
        event->client_context = 0xfeedbeef;
        event->flags = flags;
        for (unsigned int index = 0; index < sizeof(event->guid); ++index)
            event->guid[index] = event_guid[index];
    }
    return event;
}

static NTSTATUS submit_event(uint32_t provider_id, uint32_t flags, uint32_t size,
                             NTSTATUS expected)
{
    WNODE_HEADER *event = allocate_event(provider_id, flags);
    NTSTATUS status;

    if (!event)
        return 0xc0010201;
    event->size = size;
    status = IoWMIWriteEvent(event);
    if ((int32_t)status < 0) {
        if (event->client_context != 0xfeedbeef)
            expected = 0xc0010202;
        ExFreePoolWithTag(event, pool_tag);
    }
    return status == expected ? 0 : 0xc0010203;
}

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
    IoDeleteDevice(unload_device);
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry_path)
{
    void *first = 0, *second = 0;
    uint32_t first_id, second_id, replacement_id;
    uint32_t dpc_id;
    uint8_t previous_irql;
    NTSTATUS status = 0xc0010210;

    (void)registry_path;
    if (relocation != event_guid || IoWMIDeviceObjectToProviderId(0))
        return status;
    if (IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &first) ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &second))
        goto cleanup;

    status = 0xc0010211;
    if (IoWMIDeviceObjectToProviderId(first) ||
        IoWMIRegistrationControl(first, 2) != 0xc000000d ||
        IoWMIRegistrationControl(first, 1) ||
        IoWMIRegistrationControl(second, 1))
        goto cleanup;
    first_id = IoWMIDeviceObjectToProviderId(first);
    second_id = IoWMIDeviceObjectToProviderId(second);
    if (!first_id || second_id <= first_id ||
        IoWMIRegistrationControl(first, 1) != 0x40000000 ||
        IoWMIDeviceObjectToProviderId(first) != first_id ||
        IoWMIRegistrationControl(first, 4) ||
        IoWMIRegistrationControl(first, 5) ||
        IoWMIDeviceObjectToProviderId(first) != first_id)
        goto cleanup;

    status = 0xc0010212;
    if (IoWMIRegistrationControl(first, 3))
        goto cleanup;
    replacement_id = IoWMIDeviceObjectToProviderId(first);
    if (replacement_id <= second_id || IoWMIRegistrationControl(second, 2) ||
        IoWMIDeviceObjectToProviderId(second) ||
        IoWMIRegistrationControl(second, 2) != 0xc000000d)
        goto cleanup;

    status = submit_event(replacement_id, 0x20008, 0x20, 0xc0000023);
    if (!status)
        status = submit_event(replacement_id, 0x20008, 0x10000, 0x80000005);
    if (!status)
        status = submit_event(replacement_id, 0x20008, 0x30, 0xc0000008);
    if (!status)
        status = submit_event(replacement_id, 0x2008, 0x30, 0xc00000bb);
    if (!status)
        status = submit_event(replacement_id, 0x8, 0x40, 0xc000000d);
    if (status)
        goto cleanup;

    previous_irql = KfRaiseIrql(2);
    dpc_id = IoWMIDeviceObjectToProviderId(first);
    status = submit_event(replacement_id, 0x8, 0x30, 0);
    KeLowerIrql(previous_irql);
    if (status || dpc_id != replacement_id) {
        status = 0xc0010213;
        goto cleanup;
    }

    status = 0xc0010214;
    if (WmiFireEvent(first, event_guid, 6, 0, 0) ||
        WmiFireEvent(second, event_guid, 7, 0, 0) ||
        submit_event(second_id, 0x40008, 0x30, 0))
        goto cleanup;
    IoDeleteDevice(first);
    first = 0;
    status = 0xc0010215;
    if (IoWMIRegistrationControl(second, 1))
        goto cleanup;
    unload_device = second;
    driver->unload = unload;
    return 0;

cleanup:
    if (first)
        IoDeleteDevice(first);
    if (second)
        IoDeleteDevice(second);
    return status;
}
