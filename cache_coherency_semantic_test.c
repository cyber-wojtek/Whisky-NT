/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>
#ifndef CACHE_MAPPED_FAULT_TEST
#define CACHE_MAPPED_FAULT_TEST 1
#endif
struct mdl {
    struct mdl *next;
    int16_t size, flags;
    void *process, *mapped_system_va, *start_va;
    uint32_t byte_count, byte_offset;
};
struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};
_Static_assert(sizeof(struct mdl) == 0x30, "MDL");
__declspec(dllimport) void KeReportCacheIncoherentDevice(void);
__declspec(dllimport) uint32_t KeSystemFullyCacheCoherent(void);
__declspec(dllimport) void KeFlushIoBuffers(struct mdl *, uint8_t, uint8_t);
__declspec(dllimport) uint32_t KeGetRecommendedSharedDataAlignment(void);
__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, size_t, uint32_t);
__declspec(dllimport) void ExFreePool(void *);
__declspec(dllimport) struct mdl *IoAllocateMdl(void *, uint32_t, uint8_t,
                                                uint8_t, void *);
__declspec(dllimport) void IoFreeMdl(struct mdl *);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(struct mdl *);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void KeLowerIrql(uint8_t);
static void unload(void *driver) { (void)driver; }
static void (*volatile unload_pointer)(void *) = unload;
static volatile uintptr_t expected_address;
static volatile unsigned faults;
static int filter(struct exception_pointers *pointers) {
    const struct exception_record *record = pointers->record;
    if (record->code != 0xc0000005 || record->count != 2 ||
        record->information[0] || record->information[1] != expected_address)
        return 0;
    ++faults;
    return 1;
}
static uint32_t run_test(void) {
    struct mdl local = {0}, *descriptor;
    uint8_t *allocation, *aligned;
    uint32_t alignment = KeGetRecommendedSharedDataAlignment();
    uint64_t flags_before, flags_after, cr8_before, cr8_after;
    uint32_t failure = 0;
    if (!alignment || (alignment & (alignment - 1)) || alignment < 64)
        return 1;
    if (KeSystemFullyCacheCoherent() != 1)
        return 2;
    KeFlushIoBuffers((void *)1, 1, 1);
    uint8_t old_irql = KfRaiseIrql(2);
    KeReportCacheIncoherentDevice();
    KeReportCacheIncoherentDevice();
    KeLowerIrql(old_irql);
    if (KeSystemFullyCacheCoherent())
        return 3;
    KeFlushIoBuffers(&local, 0, 0);
    KeFlushIoBuffers(&local, 1, 0);
    KeFlushIoBuffers(&local, 0, 1);
    allocation = ExAllocatePoolWithTag(0x200, 16384 + alignment, 0x68636143);
    if (!allocation)
        return 4;
    aligned = (uint8_t *)(((uintptr_t)allocation + alignment - 1) &
                          ~(uintptr_t)(alignment - 1));
    for (unsigned index = 0; index < 16384; ++index)
        aligned[index] = (uint8_t)(index * 13 + 7);
    descriptor = IoAllocateMdl(aligned, 16384, 0, 0, 0);
    if (!descriptor) {
        ExFreePool(allocation);
        return 5;
    }
    MmBuildMdlForNonPagedPool(descriptor);
    for (uint8_t level = 0; level <= 2; ++level) {
        old_irql = KfRaiseIrql(level);
        __asm__ volatile("pushfq; popq %0; mov %%cr8, %1"
                         : "=r"(flags_before), "=r"(cr8_before));
        KeFlushIoBuffers(descriptor, 1, 1);
        KeFlushIoBuffers(descriptor, 0, 1);
        KeFlushIoBuffers(descriptor, 1, 0);
        KeFlushIoBuffers(descriptor, 0, 0);
        local.flags = 5;
        local.mapped_system_va = aligned;
        local.byte_count = UINT32_MAX;
        KeFlushIoBuffers(&local, 1, 0);
        __asm__ volatile("pushfq; popq %0; mov %%cr8, %1"
                         : "=r"(flags_after), "=r"(cr8_after));
        uint8_t actual = KeGetCurrentIrql();
        KeLowerIrql(old_irql);
        if (actual != level || cr8_before != cr8_after ||
            ((flags_before ^ flags_after) & 0x200)) {
            failure = 6;
            break;
        }
    }
    for (unsigned index = 0; index < 16384 && !failure; ++index)
        if (aligned[index] != (uint8_t)(index * 13 + 7))
            failure = 7;
    local.flags = 5;
    local.mapped_system_va = aligned + 1;
    local.byte_count = 127;
    KeFlushIoBuffers(&local, 1, 0);
    KeFlushIoBuffers(&local, 0, 1);
    local.mapped_system_va = aligned;
    local.byte_count = UINT32_MAX;
    KeFlushIoBuffers(&local, 1, 0);
    local.mapped_system_va = aligned;
    local.byte_count = 0;
    KeFlushIoBuffers(&local, 1, 1);
    for (unsigned iteration = 0; iteration < 16; ++iteration) {
        expected_address = 0x28;
        __try {
            KeFlushIoBuffers(0, 0, 0);
        } __except (filter(_exception_info())) {
        }
#if CACHE_MAPPED_FAULT_TEST
        expected_address = 0x100000000000ULL;
        local.mapped_system_va = (void *)expected_address;
        local.byte_count = 64;
        __try {
            KeFlushIoBuffers(&local, 1, 0);
        } __except (filter(_exception_info())) {
        }
#endif
    }
    if (faults != (CACHE_MAPPED_FAULT_TEST ? 32u : 16u))
        failure = 0x100 + faults;
    IoFreeMdl(descriptor);
    ExFreePool(allocation);
    return failure;
}
uint32_t DriverEntry(void *driver, void *registry_path) {
    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_pointer;
    uint32_t failure = run_test();
    return failure ? 0xe0520100 + failure : 0;
}
