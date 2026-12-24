/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
struct mdl {
    void *next;
    int16_t size, flags;
    uint32_t padding;
    void *process, *mapped, *start;
    uint32_t length, offset;
};
_Static_assert(sizeof(struct mdl) == 0x30, "MDL64");
__declspec(dllimport) uint64_t MmGetPhysicalAddress(const void *);
__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, size_t, uint32_t);
__declspec(dllimport) void ExFreePool(void *);
__declspec(dllimport) struct mdl *IoAllocateMdl(void *, uint32_t, uint8_t, uint8_t, void *);
__declspec(dllimport) void IoFreeMdl(struct mdl *);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(struct mdl *);
__declspec(dllimport) void MmProbeAndLockPages(struct mdl *, uint8_t, uint32_t);
__declspec(dllimport) void MmUnlockPages(struct mdl *);
__declspec(dllimport) uint64_t KeIpiGenericCall(uint64_t (*)(uint64_t), uint64_t);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
static uint8_t *pool;
static uint64_t pool_physical, shared_physical;
static volatile int32_t ipi_errors, ipi_calls;

static uint64_t probe_ipi(uint64_t argument)
{
    if (argument != 0x713b || KeGetCurrentIrql() != 14 ||
        MmGetPhysicalAddress(pool + 13) != pool_physical + 13 ||
        MmGetPhysicalAddress((void *)(uintptr_t)0xfffff7800000003cULL) != shared_physical + 0x3c ||
        KeGetCurrentIrql() != 14)
        __atomic_add_fetch(&ipi_errors, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&ipi_calls, 1, __ATOMIC_RELEASE);
    return 0;
}
static void unload(void *driver) { (void)driver; }
static void (*volatile unload_pointer)(void *) = unload;

static int verify_mdl(void *address, uint32_t length, uint8_t user)
{
    struct mdl *mdl = IoAllocateMdl(address, length, 0, 0, 0);
    uint64_t *pfns;
    int result = 1;

    if (!mdl) return 0;
    if (user) MmProbeAndLockPages(mdl, 1, 0);
    else MmBuildMdlForNonPagedPool(mdl);
    pfns = (uint64_t *)(mdl + 1);
    for (uint32_t offset = 0; offset < length; ++offset) {
        uintptr_t cursor = (uintptr_t)address + offset;
        uint32_t page = ((cursor & ~(uintptr_t)0xfff) - (uintptr_t)mdl->start) >> 12;
        uint64_t physical = (pfns[page] << 12) | (cursor & 0xfff);

        if (MmGetPhysicalAddress((void *)cursor) != physical) { result = 0; break; }
    }
    if (user) MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return result;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    uint8_t local[32];
    NTSTATUS result = 0;
    (void)registry;

    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_pointer;
    if (MmGetPhysicalAddress(0) ||
        MmGetPhysicalAddress((void *)(uintptr_t)0x0100000000000000ULL))
        return (NTSTATUS)0xe04c0001;
    pool = ExAllocatePoolWithTag(0x200, 16384, 0x71506850);
    if (!pool) return (NTSTATUS)0xe04c0002;
    pool_physical = MmGetPhysicalAddress(pool);
    shared_physical = MmGetPhysicalAddress((void *)(uintptr_t)0xfffff78000000000ULL);
    if (!pool_physical || !shared_physical ||
        MmGetPhysicalAddress((void *)(uintptr_t)0x7ffe0000) != shared_physical ||
        !verify_mdl(pool + 7, 15000, 0) ||
        !verify_mdl(local, sizeof(local), 0) ||
        !verify_mdl((void *)unload_pointer, 16, 0)) {
        result = (NTSTATUS)0xe04c0003;
        goto cleanup;
    }
    if (!verify_mdl((void *)(uintptr_t)0x30000007, 15000, 1) ||
        !verify_mdl((void *)(uintptr_t)0x7ffe003c, 32, 1)) {
        result = (NTSTATUS)0xe04c0004;
        goto cleanup;
    }
    KeIpiGenericCall(probe_ipi, 0x713b);
    if (__atomic_load_n(&ipi_errors, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&ipi_calls, __ATOMIC_ACQUIRE))
        result = (NTSTATUS)0xe04c0005;
cleanup:
    ExFreePool(pool);
    pool = 0;
    return result;
}
