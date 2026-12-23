// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef int32_t NTSTATUS;

__declspec(dllimport) uint64_t RtlGetEnabledExtendedFeatures(uint64_t mask);
__declspec(dllimport) uint8_t KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(uint8_t level);
NTSTATUS xstate_extended_save_fixture(void);

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = unload;

static uint64_t read_kuser_u64(uintptr_t address)
{
    return *(volatile const uint64_t *)address;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    static const uint64_t masks[] = {
        0,
        1,
        2,
        4,
        0x8000000000000000ULL,
        0x00000000ffffffffULL,
        0xffffffff00000000ULL,
        0x0123456789abcdefULL,
        0xffffffffffffffffULL,
    };
    const uintptr_t kuser = 0xfffff78000000000ULL;
    uint64_t expected;
    uint64_t enabled;

    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)relocation_anchor;
    expected = read_kuser_u64(kuser + 0x3d8) |
               read_kuser_u64(kuser + 0x708);
    enabled = RtlGetEnabledExtendedFeatures(UINT64_MAX);
    if (enabled != expected || RtlGetEnabledExtendedFeatures(0) != 0)
        return (NTSTATUS)0xc0021001;
    for (unsigned int index = 0; index < sizeof(masks) / sizeof(masks[0]); ++index) {
        uint64_t result = RtlGetEnabledExtendedFeatures(masks[index]);

        if (result != (enabled & masks[index]))
            return (NTSTATUS)0xc0021002;
    }
    if (RtlGetEnabledExtendedFeatures(enabled) != enabled ||
        RtlGetEnabledExtendedFeatures(~enabled) != 0)
        return (NTSTATUS)0xc0021003;
    if (enabled & 4) {
        NTSTATUS status = xstate_extended_save_fixture();
        uint8_t previous_irql;

        if (status)
            return status;
        previous_irql = KeRaiseIrqlToDpcLevel();
        status = xstate_extended_save_fixture();
        KeLowerIrql(previous_irql);
        return status;
    }
    return 0;
}
