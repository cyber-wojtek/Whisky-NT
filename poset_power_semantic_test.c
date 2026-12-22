// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef int32_t NTSTATUS;
__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t,
                                               uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) uint32_t PoSetPowerState(void *, uint32_t, uint32_t);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

static uint32_t relocation_target;
static volatile uintptr_t relocation_anchor = (uintptr_t)&relocation_target;

static void DriverUnload(void *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    void *device = 0;
    uint8_t *extension;
    uint32_t original, flags, previous;
    uint8_t old_irql;
    NTSTATUS status;

    (void)registry;
    if (relocation_anchor != (uintptr_t)&relocation_target)
        return (NTSTATUS)0xc0020c0f;
    *(void **)((uint8_t *)driver + 0x68) = (void *)DriverUnload;
    status = IoCreateDevice(driver, 0, 0, 0, 0, 0, &device);
    if (status)
        return status;

    extension = *(uint8_t **)((uint8_t *)device + 0x138);
    original = *(uint32_t *)(extension + 0x10);
    old_irql = KeGetCurrentIrql();

    previous = PoSetPowerState(device, 0, 0x15);
    flags = *(uint32_t *)(extension + 0x10);
    if (previous != (original & 0xf) || flags != ((original & ~0xfU) | 5U)) {
        status = (NTSTATUS)0xc0020c10;
        goto out;
    }

    previous = PoSetPowerState(device, 1, 0x2b);
    flags = *(uint32_t *)(extension + 0x10);
    if (previous != ((original >> 4) & 0xf) ||
        flags != ((((original & ~0xfU) | 5U) & ~0xf0U) | 0xb0U)) {
        status = (NTSTATUS)0xc0020c11;
        goto out;
    }

    previous = PoSetPowerState(device, 1, 0x2b);
    if (previous != 0xb || *(uint32_t *)(extension + 0x10) != flags) {
        status = (NTSTATUS)0xc0020c12;
        goto out;
    }

    if (PoSetPowerState(device, 2, 0xf) != 0 ||
        *(uint32_t *)(extension + 0x10) != flags) {
        status = (NTSTATUS)0xc0020c13;
        goto out;
    }

    PoSetPowerState(device, 0, original & 0xf);
    PoSetPowerState(device, 1, (original >> 4) & 0xf);
    if (*(uint32_t *)(extension + 0x10) != original ||
        KeGetCurrentIrql() != old_irql) {
        status = (NTSTATUS)0xc0020c14;
        goto out;
    }
    DbgPrintEx(77, 0, "PoSetPowerState semantic fixture passed\n");
    status = 0;

out:
    IoDeleteDevice(device);
    return status;
}
