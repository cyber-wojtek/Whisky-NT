/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

typedef int32_t NTSTATUS;

#define DO_DEVICE_INITIALIZING 0x80
#define DO_SHUTDOWN_REGISTERED 0x800
#define STATUS_PENDING ((NTSTATUS)0x103)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009a)

__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *, void *);
__declspec(dllimport) void IoDetachDevice(void *);
__declspec(dllimport) NTSTATUS IoRegisterShutdownNotification(void *);
__declspec(dllimport) NTSTATUS IoRegisterLastChanceShutdownNotification(void *);
__declspec(dllimport) void IoUnregisterShutdownNotification(void *);
__declspec(dllimport) int32_t ObfReferenceObject(void *);
__declspec(dllimport) int32_t ObfDereferenceObject(void *);
__declspec(dllimport) void IofCompleteRequest(void *, uint8_t);
__declspec(dllimport) void *IoAllocateWorkItem(void *);
__declspec(dllimport) void IoFreeWorkItem(void *);
__declspec(dllimport) void IoQueueWorkItem(
    void *, void (*)(void *, void *), uint32_t, void *);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void *PsGetCurrentProcess(void);
__declspec(dllimport) void *PsGetProcessId(void *);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

enum device_index {
    ORDINARY_LOWER, ORDINARY_TOP, PENDING, LAST_FIRST, LAST_SECOND,
    UNREGISTERED, DELETED, CANCELLED, DEVICE_COUNT,
};

static void *devices[DEVICE_COUNT];
static volatile uintptr_t relocation = (uintptr_t)devices;
static int32_t initial_refs[DEVICE_COUNT];
static const unsigned int expected[] = {
    ORDINARY_TOP, PENDING, ORDINARY_TOP, LAST_SECOND, LAST_FIRST,
};
static unsigned int received, errors;
static int attached;
static volatile int pending_completed;
static void *completion_work;

static uint32_t *device_flags(void *device)
{
    return (uint32_t *)((uint8_t *)device + 0x30);
}

static int32_t refs(void *device)
{
    ObfReferenceObject(device);
    return ObfDereferenceObject(device);
}

static void complete(void *irp, NTSTATUS status)
{
    *(NTSTATUS *)((uint8_t *)irp + 0x30) = status;
    IofCompleteRequest(irp, 0);
}

static void finish_pending(void *device, void *irp)
{
    (void)device;
    IoFreeWorkItem(completion_work);
    pending_completed = 1;
    complete(irp, 0);
}

static NTSTATUS dispatch(void *device, void *irp)
{
    uint8_t *stack = *(uint8_t **)((uint8_t *)irp + 0xb8);
    unsigned int index = received++;

    if (index >= sizeof(expected) / sizeof(expected[0]) ||
        device != devices[expected[index]] || stack[0] != 0x10 || stack[1] ||
        *(void **)(stack + 0x28) != device || *(void **)(stack + 0x30) ||
        *(void **)((uint8_t *)irp + 8) || *(void **)((uint8_t *)irp + 0x18) ||
        !*(void **)((uint8_t *)irp + 0x98) || *((uint8_t *)irp + 0x40) ||
        PsGetProcessId(PsGetCurrentProcess()) != (void *)(uintptr_t)4 ||
        KeGetCurrentIrql())
        ++errors;
    if (index == 0) {
        IoUnregisterShutdownNotification(devices[CANCELLED]);
        if ((*device_flags(devices[CANCELLED]) & DO_SHUTDOWN_REGISTERED) ||
            refs(devices[CANCELLED]) != initial_refs[CANCELLED])
            ++errors;
        /* A driver's failure status does not cancel later notifications. */
        complete(irp, (NTSTATUS)0xc0000001);
        return (NTSTATUS)0xc0000001;
    }
    if (device == devices[PENDING]) {
        completion_work = IoAllocateWorkItem(device);
        if (completion_work) {
            stack[3] |= 1; /* IoMarkIrpPending */
            IoQueueWorkItem(completion_work, finish_pending, 0, irp);
            return STATUS_PENDING;
        }
        ++errors;
    }
    if (index >= 2 && !pending_completed)
        ++errors;
    complete(irp, 0);
    return 0;
}

static void cleanup(void)
{
    if (attached) {
        IoDetachDevice(devices[ORDINARY_LOWER]);
        attached = 0;
    }
    for (unsigned int index = 0; index < DEVICE_COUNT; ++index)
        if (devices[index])
            IoDeleteDevice(devices[index]);
}

static void unload(void *driver)
{
    (void)driver;
#ifdef WHISKY_SHUTDOWN_ALLOCATION_FAILURE
    if (!received && !errors)
        DbgPrintEx(0, 0, "WHISKY_SHUTDOWN_ALLOCATION PASS\n");
    else
        DbgPrintEx(0, 0, "WHISKY_SHUTDOWN_ALLOCATION FAIL\n");
#else
    if (received == sizeof(expected) / sizeof(expected[0]) && !errors &&
        refs(devices[ORDINARY_LOWER]) == initial_refs[ORDINARY_LOWER] &&
        refs(devices[PENDING]) == initial_refs[PENDING] &&
        refs(devices[LAST_FIRST]) == initial_refs[LAST_FIRST] &&
        refs(devices[LAST_SECOND]) == initial_refs[LAST_SECOND] &&
        (*device_flags(devices[ORDINARY_LOWER]) & DO_SHUTDOWN_REGISTERED))
        DbgPrintEx(0, 0, "WHISKY_SHUTDOWN_NOTIFICATION PASS\n");
    else
        DbgPrintEx(0, 0, "WHISKY_SHUTDOWN_NOTIFICATION FAIL received=%u errors=%u\n",
                   received, errors);
#endif
    cleanup();
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    NTSTATUS status = (NTSTATUS)0xc0021901;

    (void)registry;
    if (relocation != (uintptr_t)devices)
        return status;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    *(void **)((uint8_t *)driver + 0x70 + 0x10 * 8) = (void *)dispatch;
    for (unsigned int index = 0; index < DEVICE_COUNT; ++index) {
        status = IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &devices[index]);
        if (status < 0)
            goto fail;
        if (index != ORDINARY_TOP)
            *device_flags(devices[index]) &= ~DO_DEVICE_INITIALIZING;
    }
    status = (NTSTATUS)0xc0021905;
    if (IoAttachDeviceToDeviceStack(devices[ORDINARY_TOP], devices[ORDINARY_LOWER]) !=
        devices[ORDINARY_LOWER])
        goto fail;
    attached = 1;
    *device_flags(devices[ORDINARY_TOP]) &= ~DO_DEVICE_INITIALIZING;
    for (unsigned int index = 0; index < DEVICE_COUNT; ++index)
        initial_refs[index] = refs(devices[index]);

#ifdef WHISKY_SHUTDOWN_ALLOCATION_FAILURE
    status = (NTSTATUS)0xc0021902;
    for (unsigned int index = 0; index < DEVICE_COUNT; ++index) {
        void *device = devices[index];

        if (IoRegisterShutdownNotification(device) != STATUS_INSUFFICIENT_RESOURCES ||
            IoRegisterLastChanceShutdownNotification(device) != STATUS_INSUFFICIENT_RESOURCES ||
            (*device_flags(device) & DO_SHUTDOWN_REGISTERED) ||
            refs(device) != initial_refs[index])
            goto fail;
    }
#else
    status = (NTSTATUS)0xc0021903;
    if (IoRegisterShutdownNotification(devices[CANCELLED]) ||
        IoRegisterLastChanceShutdownNotification(devices[CANCELLED]) ||
        IoRegisterShutdownNotification(devices[ORDINARY_LOWER]) ||
        IoRegisterShutdownNotification(devices[PENDING]) ||
        IoRegisterShutdownNotification(devices[ORDINARY_LOWER]) ||
        IoRegisterLastChanceShutdownNotification(devices[LAST_FIRST]) ||
        IoRegisterLastChanceShutdownNotification(devices[LAST_SECOND]) ||
        IoRegisterShutdownNotification(devices[UNREGISTERED]) ||
        IoRegisterShutdownNotification(devices[UNREGISTERED]) ||
        IoRegisterLastChanceShutdownNotification(devices[UNREGISTERED]) ||
        IoRegisterLastChanceShutdownNotification(devices[UNREGISTERED]) ||
        IoRegisterShutdownNotification(devices[DELETED]) ||
        IoRegisterLastChanceShutdownNotification(devices[DELETED]))
        goto fail;
    if (refs(devices[ORDINARY_LOWER]) != initial_refs[ORDINARY_LOWER] + 2 ||
        refs(devices[UNREGISTERED]) != initial_refs[UNREGISTERED] + 4 ||
        refs(devices[DELETED]) != initial_refs[DELETED] + 2 ||
        !(*device_flags(devices[UNREGISTERED]) & DO_SHUTDOWN_REGISTERED))
        goto fail;
    status = (NTSTATUS)0xc0021904;
    IoUnregisterShutdownNotification(devices[UNREGISTERED]);
    IoUnregisterShutdownNotification(devices[UNREGISTERED]);
    if ((*device_flags(devices[UNREGISTERED]) & DO_SHUTDOWN_REGISTERED) ||
        refs(devices[UNREGISTERED]) != initial_refs[UNREGISTERED])
        goto fail;
    ObfReferenceObject(devices[DELETED]);
    IoDeleteDevice(devices[DELETED]);
    if ((*device_flags(devices[DELETED]) & DO_SHUTDOWN_REGISTERED) ||
        refs(devices[DELETED]) != initial_refs[DELETED]) {
        ObfDereferenceObject(devices[DELETED]);
        devices[DELETED] = 0;
        goto fail;
    }
    ObfDereferenceObject(devices[DELETED]);
    devices[DELETED] = 0;
#endif
    return 0;

fail:
    cleanup();
    return status;
}
