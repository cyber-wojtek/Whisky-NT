#include <stdint.h>

#define NULL ((void *)0)
typedef uint32_t NTSTATUS;
typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) NTSTATUS DbgkWerCaptureLiveKernelDump(
    const uint16_t *dump_name, uint32_t dump_type, uint64_t arg3,
    uint64_t arg4, uint64_t arg5, uint64_t arg6, uint64_t arg7,
    uint64_t arg8, uint32_t flags);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t level);
__declspec(dllimport) void KeLowerIrql(uint8_t level);

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
}
static void (*volatile relocation_anchor)(DRIVER_OBJECT *) = unload;

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    uint8_t previous;
    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload)
        return 0xc0010401U;
    if ((uint32_t)DbgkWerCaptureLiveKernelDump(NULL, 0, 0, 0, 0, 0, 0, 0, 0) !=
            0xc00000a3U ||
        (uint32_t)DbgkWerCaptureLiveKernelDump(
            (const uint16_t *)(uintptr_t)1, 0, 0, 0, 0, 0, 0, 0, 0) !=
            0xc00000a3U)
        return 0xc0010402U;
    previous = KfRaiseIrql(2);
    NTSTATUS status = DbgkWerCaptureLiveKernelDump(
        (const uint16_t *)(uintptr_t)1, 0, 0, 0, 0, 0, 0, 0, 0);
    KeLowerIrql(previous);
    if ((uint32_t)status != 0xc0000148U)
        return 0xc0010403U;
    return 0;
}
