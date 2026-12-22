// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
struct unicode_string { uint16_t length, capacity; uint16_t *buffer; };
struct attributes { uint32_t length; uintptr_t root; struct unicode_string *name;
    uint32_t flags; void *security; void *qos; };
struct property_key { uint8_t guid[16]; uint32_t id; };
__declspec(dllimport) NTSTATUS IoReportRootDevice(void *);
__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) uint32_t PoSetPowerState(void *, uint32_t, uint32_t);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *, void *);
__declspec(dllimport) void IoDetachDevice(void *);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) NTSTATUS IofCallDriver(void *, void *);
__declspec(dllimport) void IoRegisterDriverReinitialization(void *, void *, void *);
__declspec(dllimport) void *IoAllocateWorkItem(void *);
__declspec(dllimport) void IoQueueWorkItem(void *, void *, uint32_t, void *);
__declspec(dllimport) void IoFreeWorkItem(void *);
__declspec(dllimport) NTSTATUS ZwOpenKey(uintptr_t *, uint32_t, struct attributes *);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(uintptr_t, void *, uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) NTSTATUS ZwSetValueKey(uintptr_t, void *, uint32_t, uint32_t, void *, uint32_t);
__declspec(dllimport) NTSTATUS ZwClose(uintptr_t);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) NTSTATUS IoGetDevicePropertyData(void *, const void *, uint32_t, uint32_t,
    uint32_t, void *, uint32_t *, uint32_t *);
__declspec(dllimport) void KeBugCheckEx(uint32_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);
static void *pdo, *fdo, *lower;
static volatile uintptr_t relocation_anchor = (uintptr_t)&pdo;
static volatile uint32_t additions, starts;
static volatile NTSTATUS callback_status;
static _Alignas(8) uint8_t delay_event[24];
static void *verification_device, *verification_work;

static NTSTATUS verify_power_state(void *device)
{
    uint8_t *extension = *(uint8_t **)((uint8_t *)device + 0x138);
    uint32_t original = *(uint32_t *)(extension + 0x10);
    uint32_t flags;
    uint32_t previous;
    uint8_t old_irql = KeGetCurrentIrql();

    previous = PoSetPowerState(device, 0, 0x15);
    flags = *(uint32_t *)(extension + 0x10);
    if (previous != (original & 0xf) ||
        flags != ((original & ~0xfU) | 5U))
        return (NTSTATUS)0xc0020c10;

    previous = PoSetPowerState(device, 1, 0x2b);
    flags = *(uint32_t *)(extension + 0x10);
    if (previous != ((original >> 4) & 0xf) ||
        flags != (((original & ~0xfU) | 5U) & ~0xf0U | 0xb0U))
        return (NTSTATUS)0xc0020c11;

    previous = PoSetPowerState(device, 1, 0x2b);
    if (previous != 0xb || *(uint32_t *)(extension + 0x10) != flags)
        return (NTSTATUS)0xc0020c12;

    if (PoSetPowerState(device, 2, 0xf) != 0 ||
        *(uint32_t *)(extension + 0x10) != flags)
        return (NTSTATUS)0xc0020c13;

    PoSetPowerState(device, 0, original & 0xf);
    PoSetPowerState(device, 1, (original >> 4) & 0xf);
    if (*(uint32_t *)(extension + 0x10) != original)
        return (NTSTATUS)0xc0020c14;
    if (KeGetCurrentIrql() != old_irql)
        return (NTSTATUS)0xc0020c15;
    return 0;
}

static struct unicode_string string(uint16_t *text)
{
    uint16_t chars = 0;
    while (text[chars])
        ++chars;
    struct unicode_string result = { chars * 2, (chars + 1) * 2, text };
    return result;
}

static NTSTATUS dispatch(void *device, void *irp)
{
    uint8_t *stack = *(uint8_t **)((uint8_t *)irp + 0xb8);
    (void)device;
    if (stack[0] == 0x1b && stack[1] == 0) {
        if (*(void **)(stack + 8) || *(void **)(stack + 0x10))
            callback_status = (NTSTATUS)0xc0020c01;
        ++starts;
    }
    ++*((uint8_t *)irp + 0x43);
    *(void **)((uint8_t *)irp + 0xb8) = stack + 0x48;
    return IofCallDriver(lower, irp);
}

static NTSTATUS add_device(void *driver, void *physical)
{
    ++additions;
    pdo = physical;
    NTSTATUS status = IoCreateDevice(driver, 0, 0, 0x2a, 0, 0, &fdo);
    if (status)
        return status;
    lower = IoAttachDeviceToDeviceStack(fdo, pdo);
    if (!lower)
        return (NTSTATUS)0xc0020c02;
    *(uint32_t *)((uint8_t *)fdo + 0x30) &= ~0x80U;
    return 0;
}

static void verify_lifecycle(void *device, void *context)
{
    const int64_t timeout = -10000;
    uint8_t value = 0;
    uint32_t required = 0, type = 0;
    static const struct property_key reported = {
        {0,0x71,0x49,0x80,0x73,0x8c,0xb9,0x48,0xaa,0xd9,0xce,0x38,0x7e,0x19,0xc5,0x6e}, 2
    };
    (void)context;
    (void)device;
    for (unsigned retry = 0; retry < 2000 && !starts; ++retry)
        KeWaitForSingleObject(delay_event, 0, 0, 0, &timeout);
    if (additions != 1 || starts != 1 || callback_status ||
        IoGetDevicePropertyData(pdo, &reported, 0, 0, 1, &value, &required, &type) ||
        value != 0xff || required != 1 || type != 0x11)
        KeBugCheckEx(0xc0020c03, additions, starts, callback_status, type);
    required = type = 0;
    if (IoGetDevicePropertyData(pdo, &reported, 0, 0, 0, 0, &required, &type) !=
        (NTSTATUS)0xc0000023 || required != 1 || type != 0x11)
        KeBugCheckEx(0xc0020c04, required, type, 0, 0);
    DbgPrintEx(77, 0, "root report fixture AddDevice/StartDevice/property passed\n");
}

static void reinitialize(void *driver, void *context, uint32_t count)
{
    (void)driver;
    (void)context;
    if (count != 1)
        KeBugCheckEx(0xc0020c0e, count, 0, 0, 0);
    IoQueueWorkItem(verification_work, (void *)verify_lifecycle, 1, 0);
}

static void unload(void *driver)
{
    (void)driver;
    if (fdo) {
        IoDetachDevice(lower);
        IoDeleteDevice(fdo);
        fdo = 0;
    }
    IoFreeWorkItem(verification_work);
    IoDeleteDevice(verification_device);
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    static uint16_t path[] = u"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\WhiskyRootTest\\0000";
    static uint16_t hardware[] = u"ROOT\\WhiskyRootTest";
    static uint16_t service[] = u"WhiskyRootTest";
    static uint16_t hardware_name[] = u"HardwareID", service_name[] = u"Service";
    static uint16_t flags_name[] = u"ConfigFlags";
    struct unicode_string name = string(path);
    struct attributes attributes = { sizeof(attributes), 0, &name, 0x240, 0, 0 };
    uintptr_t key;
    _Alignas(8) uint8_t buffer[128];
    uint32_t required = 0;
    struct unicode_string *leaf = (void *)(*(uint8_t **)((uint8_t *)driver + 0x30) + 0x18);
    (void)registry;
    if (relocation_anchor != (uintptr_t)&pdo)
        return (NTSTATUS)0xc0020c0d;
    if (leaf->length != sizeof(service) - 2 || leaf->capacity != sizeof(service))
        return (NTSTATUS)0xc0020c05;
    for (unsigned index = 0; index < sizeof(service) / 2; ++index)
        if (leaf->buffer[index] != service[index])
            return (NTSTATUS)0xc0020c06;
    *(void **)((uint8_t *)driver + 0x70 + 0x1b * 8) = (void *)dispatch;
    *(void **)(*(uint8_t **)((uint8_t *)driver + 0x30) + 8) = (void *)add_device;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    KeInitializeEvent(delay_event, 0, 0);
    NTSTATUS status = IoCreateDevice(driver, 0, 0, 0x2a, 0, 0, &verification_device);
    if (status)
        return status;
    status = verify_power_state(verification_device);
    if (status)
        return status;
    verification_work = IoAllocateWorkItem(verification_device);
    if (!verification_work)
        return (NTSTATUS)0xc000009a;
    status = IoReportRootDevice(driver);
    if (status)
        return status;
    if (!(*(uint32_t *)((uint8_t *)driver + 0x10) & 0x800) ||
        ZwOpenKey(&key, 0x2001f, &attributes))
        return (NTSTATUS)0xc0020c07;
    name = string(hardware_name);
    status = ZwQueryValueKey(key, &name, 2, buffer, sizeof(buffer), &required);
    if (!status && (*(uint32_t *)(buffer + 4) != 7 ||
        *(uint32_t *)(buffer + 8) != sizeof(hardware) + 2))
        status = (NTSTATUS)0xc0020c08;
    for (unsigned index = 0; !status && index < sizeof(hardware) / 2; ++index)
        if (((uint16_t *)(buffer + 12))[index] != hardware[index])
            status = (NTSTATUS)0xc0020c09;
    name = string(service_name);
    if (!status)
        status = ZwQueryValueKey(key, &name, 2, buffer, sizeof(buffer), &required);
    if (!status && (*(uint32_t *)(buffer + 4) != 1 ||
        *(uint32_t *)(buffer + 8) != sizeof(service)))
        status = (NTSTATUS)0xc0020c0a;
    name = string(flags_name);
    if (!status)
        status = ZwQueryValueKey(key, &name, 2, buffer, sizeof(buffer), &required);
    if (!status && (*(uint32_t *)(buffer + 4) != 4 ||
        *(uint32_t *)(buffer + 8) != 4 || *(uint32_t *)(buffer + 12) != 0x20))
        status = (NTSTATUS)0xc0020c0b;
    uint32_t configured = 0;
    if (!status)
        status = ZwSetValueKey(key, &name, 0, 4, &configured, sizeof(configured));
    if (!status)
        status = IoReportRootDevice(driver);
    if (!status)
        status = ZwQueryValueKey(key, &name, 2, buffer, sizeof(buffer), &required);
    if (!status && *(uint32_t *)(buffer + 12))
        status = (NTSTATUS)0xc0020c0c;
    ZwClose(key);
    if (!status)
        IoRegisterDriverReinitialization(driver, (void *)reinitialize, 0);
    return status;
}
