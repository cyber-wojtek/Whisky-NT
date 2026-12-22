#include <stdint.h>

typedef int32_t NTSTATUS;

__declspec(dllimport) void KeInitializeGuardedMutex(void *mutex);

static uint8_t relocation_anchor;
static uint8_t *volatile relocated_anchor = &relocation_anchor;

static void DriverUnload(void *driver_object)
{
    (void)driver_object;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    uint64_t guarded_mutex[6] __attribute__((aligned(8)));
    uint8_t *bytes = (uint8_t *)guarded_mutex;

    (void)driver_object;
    (void)registry_path;
    *(void **)((uint8_t *)driver_object + 0x68) = DriverUnload;
    if (relocated_anchor != &relocation_anchor)
        return (NTSTATUS)0xc002016f;
    for (unsigned int index = 0; index < sizeof(guarded_mutex); ++index)
        bytes[index] = 0xa5;

    KeInitializeGuardedMutex(guarded_mutex);

    if (*(uint32_t *)(bytes + 0x00) != 1)
        return (NTSTATUS)0xc0020170;
    if (*(uint64_t *)(bytes + 0x08) != 0)
        return (NTSTATUS)0xc0020174;
    if (*(uint32_t *)(bytes + 0x10) != 0)
        return (NTSTATUS)0xc0020175;
    if (*(uint32_t *)(bytes + 0x18) != 0xa5060001U)
        return (NTSTATUS)0xc0020176;
    if (*(uint32_t *)(bytes + 0x1c) != 0)
        return (NTSTATUS)0xc0020177;
    if (*(uintptr_t *)(bytes + 0x20) != (uintptr_t)(bytes + 0x20))
        return (NTSTATUS)0xc0020178;
    if (*(uintptr_t *)(bytes + 0x28) != (uintptr_t)(bytes + 0x20))
        return (NTSTATUS)0xc0020179;

    for (unsigned int index = 0x04; index < 0x08; ++index)
        if (bytes[index] != 0xa5)
            return (NTSTATUS)0xc0020171;
    for (unsigned int index = 0x14; index < 0x18; ++index)
        if (bytes[index] != 0xa5)
            return (NTSTATUS)0xc0020172;
    if (bytes[0x1b] != 0xa5)
        return (NTSTATUS)0xc0020173;

    return 0;
}
