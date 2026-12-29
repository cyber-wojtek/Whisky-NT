/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    unsigned short *buffer;
};

__declspec(dllimport) void *IoAllocateMdl(void *address, ULONG length,
                                          UCHAR secondary, UCHAR charge_quota,
                                          void *irp);
__declspec(dllimport) unsigned long long MmSizeOfMdl(
    void *address, unsigned long long length);
__declspec(dllimport) void IoFreeMdl(void *mdl);
__declspec(dllimport) void IoBuildPartialMdl(void *source, void *target,
                                            void *address, ULONG length);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(void *mdl);
__declspec(dllimport) void MmProbeAndLockPages(void *mdl, UCHAR access_mode,
                                               ULONG operation);
__declspec(dllimport) void MmUnlockPages(void *mdl);
__declspec(dllimport) void *MmGetSystemAddressForMdlSafe(void *mdl,
                                                          ULONG priority);
__declspec(dllimport) void *MmMapLockedPagesSpecifyCache(
    void *mdl, UCHAR mode, ULONG cache_type, void *requested_address,
    ULONG bugcheck_on_failure, ULONG priority);
__declspec(dllimport) void MmUnmapLockedPages(void *address, void *mdl);
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR level);
__declspec(dllimport) void *MmMapIoSpaceEx(unsigned long long physical_address,
                                          unsigned long long length,
                                          ULONG protection);
__declspec(dllimport) void MmUnmapIoSpace(void *address,
                                        unsigned long long length);

static unsigned char source_buffer[64] __attribute__((aligned(16))) = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
};
static unsigned char irp[0xd0] __attribute__((aligned(16)));
static _Alignas(4096) UCHAR partial_buffer[3 * 4096];
static void *volatile force_base_relocation = &source_buffer;

static void unload(void *driver)
{
    (void)driver;
}

static NTSTATUS test_mdl_size(void)
{
    static const struct {
        uintptr_t address;
        unsigned long long length;
        unsigned long long expected;
    } cases[] = {
        {0x1000, 0, 0x30},
        {0x1000, 1, 0x38},
        {0x1000, 0x1000, 0x38},
        {0x1000, 0x1001, 0x40},
        {0x1fff, 1, 0x38},
        {0x1fff, 2, 0x40},
        {UINTPTR_MAX, 0, 0x38},
        {0x1000, UINT64_MAX, 0x30},
    };

    for (unsigned int index = 0;
         index < sizeof(cases) / sizeof(cases[0]); ++index) {
        if (MmSizeOfMdl((void *)cases[index].address, cases[index].length) !=
            cases[index].expected)
            return (NTSTATUS)0xc0012301;
    }
    return 0;
}

static NTSTATUS test_partial_mdl(void)
{
    UCHAR *start = partial_buffer + 23;
    UCHAR *view = partial_buffer + 4096 + 17;
    const ULONG delta = (ULONG)(view - start);
    const ULONG span = 2 * 4096;
    const ULONG priority = 0x40000020U;
    UCHAR *source = IoAllocateMdl(start, span, 0, 0, 0);
    UCHAR *partial = IoAllocateMdl(view, span - 17, 0, 0, 0);
    UCHAR *parent_mapping, *partial_mapping;
    NTSTATUS status = (NTSTATUS)0xc0012310;
    if (!source || !partial)
        goto out;
    MmProbeAndLockPages(source, 0, 1);
    view[0] = 0x36;
    view[4089] = 0x81;
    IoBuildPartialMdl(source, partial, view, 4090);
    status = (NTSTATUS)0xc0012311;
    if (*(USHORT *)(partial + 0x0a) != 0x98 ||
        *(void **)(partial + 0x20) != partial_buffer + 4096 ||
        *(ULONG *)(partial + 0x28) != 4090 ||
        *(ULONG *)(partial + 0x2c) != 17 ||
        *(uint64_t *)(partial + 0x30) != *(uint64_t *)(source + 0x38) ||
        *(uint64_t *)(partial + 0x38) != *(uint64_t *)(source + 0x40))
        goto unlock;
    partial_mapping = MmMapLockedPagesSpecifyCache(partial, 0, 1, 0, 0,
                                                  priority);
    if (!partial_mapping)
        goto unlock;
    status = (NTSTATUS)0xc0012312;
    if (partial_mapping[0] != 0x36 || partial_mapping[4089] != 0x81 ||
        (*(USHORT *)(partial + 0x0a) & 0x31) != 0x31)
        goto unlock;
    partial_mapping[0] = 0xa2;
    if (view[0] != 0xa2)
        goto unlock;
    MmUnmapLockedPages(partial_mapping, partial);
    if (*(USHORT *)(partial + 0x0a) & 0x21)
        goto unlock;

    parent_mapping = MmGetSystemAddressForMdlSafe(source, priority);
    if (!parent_mapping)
        goto unlock;
    IoBuildPartialMdl(source, partial, view, 0);
    status = (NTSTATUS)0xc0012313;
    partial_mapping = MmGetSystemAddressForMdlSafe(partial, priority);
    if (partial_mapping != parent_mapping + delta ||
        *(ULONG *)(partial + 0x28) != span - delta ||
        (*(USHORT *)(partial + 0x0a) & 0x31) != 0x11)
        goto unlock;
    MmUnlockPages(source);
    IoFreeMdl(source);
    source = 0;
    if (partial_mapping[0] != 0xa2 || partial_mapping[4089] != 0x81)
        goto out;

    source = IoAllocateMdl(start, span, 0, 0, 0);
    status = (NTSTATUS)0xc0012314;
    if (!source)
        goto out;
    MmBuildMdlForNonPagedPool(source);
    IoBuildPartialMdl(source, partial, view, 16);
    if (MmGetSystemAddressForMdlSafe(partial, priority) != view ||
        (*(USHORT *)(partial + 0x0a) & 0x1f) != 0x1c)
        goto out;
    status = 0;
    goto out;

unlock:
    MmUnlockPages(source);
out:
    if (partial)
        IoFreeMdl(partial);
    if (source)
        IoFreeMdl(source);
    return status;
}

static NTSTATUS test_executable_image_alias_permissions(void)
{
    /* The local APIC aperture is MMIO on the stock x86 guest. Exercise the
     * mapping request without reading, writing, or executing that aperture. */
    const unsigned long long local_apic_aperture = 0xfee00000ULL;
    const void *entry = (const void *)unload;
    unsigned long long physical;
    void *mdl = IoAllocateMdl((void *)entry, 1, 0, 0, 0);
    void *io_alias;
    NTSTATUS status = 0;

    if (!mdl)
        return (NTSTATUS)0xc0012206;
    MmProbeAndLockPages(mdl, 0, 0);
    physical = (*(unsigned long long *)((UCHAR *)mdl + 0x30) << 12) |
               *(ULONG *)((UCHAR *)mdl + 0x2c);
    if (MmGetSystemAddressForMdlSafe(mdl, 0x40000000U))
        status = (NTSTATUS)0xc0012207;
    if (MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, 0x40000010U))
        status = (NTSTATUS)0xc001220c;
    io_alias = MmMapIoSpaceEx(physical, 1, 0x04);
    if (io_alias) {
        MmUnmapIoSpace(io_alias, 1);
        status = (NTSTATUS)0xc0012208;
    }
    io_alias = MmMapIoSpaceEx(physical, 1, 0x02);
    if (!io_alias) {
        status = (NTSTATUS)0xc0012209;
    } else {
        if (*(const volatile UCHAR *)io_alias != *(const volatile UCHAR *)entry)
            status = (NTSTATUS)0xc001220a;
        MmUnmapIoSpace(io_alias, 1);
    }
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    io_alias = MmMapIoSpaceEx(local_apic_aperture, 1, 0x20);
    if (io_alias) {
        MmUnmapIoSpace(io_alias, 1);
        status = (NTSTATUS)0xc001220b;
    }
    return status;
}

static NTSTATUS test_physical_alias(void *mdl)
{
    static const ULONG protections[] = {0x02, 0x04, 0x20, 0x40};
    unsigned long long physical =
        (*(unsigned long long *)((UCHAR *)mdl + 0x30) << 12) |
        *(ULONG *)((UCHAR *)mdl + 0x2c);

    for (unsigned int index = 0; index < sizeof(protections) / sizeof(*protections); ++index) {
        volatile UCHAR *alias = MmMapIoSpaceEx(physical, 8, protections[index]);
        UCHAR value;

        if (!alias)
            return (NTSTATUS)0xc0012201;
        value = alias[3];
        if (protections[index] == 0x04) {
            alias[3] = 0x24;
            if (((volatile UCHAR *)source_buffer)[3] != 0x24)
                value = 0;
            alias[3] = 0x44;
        }
        MmUnmapIoSpace((void *)alias, 8);
        if (value != 0x44)
            return (NTSTATUS)0xc0012202;
    }
    return 0;
}

static NTSTATUS test_executable_alias(void)
{
    static const UCHAR kpcr_load_code[] = {
        0x65, 0x48, 0x8b, 0x04, 0x25,       /* MOV RAX, GS:[disp32] */
        0x18, 0, 0, 0,
        0xc3,                               /* RET */
    };
    volatile UCHAR *source = source_buffer + 16;
    unsigned long long (*routine)(void);
    unsigned long long (*io_routine)(void) = 0;
    unsigned long long physical, self, prcb;
    ULONG cpuid_leaf = 0;
    NTSTATUS status = 0;
    void *mdl = IoAllocateMdl((void *)source, sizeof(kpcr_load_code), 0, 0, 0);

    if (!mdl)
        return (NTSTATUS)0xc0012203;
    for (unsigned int index = 0; index < sizeof(kpcr_load_code); ++index)
        if (source[index] != 0)
            return (NTSTATUS)0xc0012206;
    for (unsigned int index = 0; index < sizeof(kpcr_load_code); ++index)
        source[index] = kpcr_load_code[index];
    MmProbeAndLockPages(mdl, 0, 0);
    routine = MmGetSystemAddressForMdlSafe(mdl, 0x80000000U);
    physical = (*(unsigned long long *)((UCHAR *)mdl + 0x30) << 12) |
               *(ULONG *)((UCHAR *)mdl + 0x2c);
    io_routine = MmMapIoSpaceEx(physical, sizeof(kpcr_load_code), 0x20);
    __asm__ volatile("movq %%gs:0x18, %0" : "=r"(self));
    if (!routine || !io_routine || (void *)routine == (void *)source ||
        (void *)io_routine == (void *)source || routine == io_routine ||
        !self || routine() != self || io_routine() != self) {
        status = (NTSTATUS)0xc0012204;
        goto unmap;
    }

    source[5] = 0x20;
    __asm__ volatile("cpuid" : "+a"(cpuid_leaf) : : "rbx", "rcx", "rdx", "memory");
    __asm__ volatile("movq %%gs:0x20, %0" : "=r"(prcb));
    if (!prcb || routine() != prcb || io_routine() != prcb) {
        status = (NTSTATUS)0xc0012205;
    }
    for (unsigned int index = 0; index < sizeof(kpcr_load_code); ++index)
        if (source[index] != (index == 5 ? 0x20 : kpcr_load_code[index]))
            status = (NTSTATUS)0xc0012207;

unmap:
    if (io_routine)
        MmUnmapIoSpace((void *)io_routine, sizeof(kpcr_load_code));
    for (unsigned int index = 0; index < sizeof(kpcr_load_code); ++index)
        if (source[index] != (index == 5 ? 0x20 : kpcr_load_code[index]))
            status = (NTSTATUS)0xc0012207;
    MmUnlockPages(mdl);
    IoFreeMdl(mdl);
    return status;
}

static NTSTATUS test_explicit_system_mapping(void)
{
    const ULONG normal_nx = 0x40000010U;
    volatile UCHAR *source = source_buffer + 3;
    void *mdl = IoAllocateMdl((void *)source, 20, 0, 0, 0);
    USHORT *flags;
    void **mapped_va;
    volatile UCHAR *alias;
    unsigned long long *pfn;
    unsigned long long original_pfn;
    NTSTATUS status = 0;
    UCHAR previous_irql;

    if (!mdl)
        return (NTSTATUS)0xc0012210;
    flags = (USHORT *)((UCHAR *)mdl + 0x0a);
    mapped_va = (void **)((UCHAR *)mdl + 0x18);
    pfn = (unsigned long long *)((UCHAR *)mdl + 0x30);
    if (MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, normal_nx)) {
        IoFreeMdl(mdl);
        return (NTSTATUS)0xc0012211;
    }
    MmProbeAndLockPages(mdl, 0, 1);
    original_pfn = *pfn;
    if (MmMapLockedPagesSpecifyCache(mdl, 0, 6, 0, 0, normal_nx) ||
        (*flags & 3) != 2 || *mapped_va) {
        status = (NTSTATUS)0xc0012212;
        goto unlock;
    }

    alias = MmMapLockedPagesSpecifyCache(mdl, 0, 1, (void *)source,
                                         0, normal_nx);
    if (!alias || alias == source || alias[0] != 0x44 || alias[3] != 0x77 ||
        *mapped_va != (void *)alias || (*flags & 3) != 3 ||
        MmGetSystemAddressForMdlSafe(mdl, normal_nx) != (void *)alias ||
        MmMapLockedPagesSpecifyCache(mdl, 0, 1, 0, 0, normal_nx)) {
        status = (NTSTATUS)0xc0012213;
        goto unlock;
    }
    alias[0] = 0x24;
    if (source[0] != 0x24)
        status = (NTSTATUS)0xc0012214;
    source[0] = 0x44;
    MmUnmapLockedPages((void *)alias, mdl);
    if ((*flags & 0x23) != 2 || *mapped_va != (void *)alias ||
        *pfn != original_pfn)
        status = (NTSTATUS)0xc0012215;
    if (status)
        goto unlock;

    previous_irql = KeRaiseIrqlToDpcLevel();
    alias = MmMapLockedPagesSpecifyCache(mdl, 0, 2, 0, 0,
                                         normal_nx | 0x80000000U);
    if (!alias || alias[0] != 0x44 || (*flags & 3) != 3)
        status = (NTSTATUS)0xc0012216;
    if (alias)
        MmUnmapLockedPages((void *)alias, mdl);
    KeLowerIrql(previous_irql);
    if ((*flags & 0x23) != 2 || *pfn != original_pfn)
        status = (NTSTATUS)0xc0012217;
    if (!status && !MmGetSystemAddressForMdlSafe(mdl, normal_nx))
        status = (NTSTATUS)0xc0012218;

unlock:
    MmUnlockPages(mdl);
    if ((*flags & 3) || *mapped_va)
        status = (NTSTATUS)0xc0012219;
    IoFreeMdl(mdl);
    return status;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    void *first;
    void *second;
    void *locked;
    void *address;
    NTSTATUS status;

    (void)registry_path;
    status = test_mdl_size();
    if (status)
        return status;
    if (force_base_relocation != &source_buffer)
        return (NTSTATUS)0xc0000010;
    status = test_executable_image_alias_permissions();
    if (status)
        return status;
    first = IoAllocateMdl(source_buffer, sizeof(source_buffer), 0, 0, irp);
    if (!first || *(USHORT *)((unsigned char *)first + 0x08) < 0x38 ||
        *(ULONG *)((unsigned char *)first + 0x28) != sizeof(source_buffer))
        return (NTSTATUS)0xc0000001;
    second = IoAllocateMdl(source_buffer + 8, 16, 1, 0, irp);
    if (!second || *(void **)(irp + 0x08) != first ||
        *(void **)first != second || *(void **)second != 0)
        return (NTSTATUS)0xc0000002;
    MmBuildMdlForNonPagedPool(first);
    MmBuildMdlForNonPagedPool(second);
    address = MmGetSystemAddressForMdlSafe(first, 0);
    if (address != source_buffer ||
        ((unsigned char *)address)[3] != 0x44)
        return (NTSTATUS)0xc0000003;
    address = MmGetSystemAddressForMdlSafe(second, 0);
    if (address != source_buffer + 8)
        return (NTSTATUS)0xc0000004;
    status = test_physical_alias(first);
    IoFreeMdl(first);
    if (*(void **)(irp + 0x08) != first)
        return (NTSTATUS)0xc0000005;
    IoFreeMdl(second);
    if (status)
        return status;

    locked = IoAllocateMdl(source_buffer + 3, 20, 0, 0, 0);
    if (!locked)
        return (NTSTATUS)0xc0000006;
    MmProbeAndLockPages(locked, 0, 1);
    if (!(*(USHORT *)((unsigned char *)locked + 0x0a) & 0x0002)) {
        IoFreeMdl(locked);
        return (NTSTATUS)0xc0000007;
    }
    address = MmGetSystemAddressForMdlSafe(locked, 0);
    status = 0;
    if (!address)
        status = (NTSTATUS)0xc0000008;
    else if (((volatile unsigned char *)address)[0] != 0x44)
        status = (NTSTATUS)0xc0012220;
    else if (((volatile unsigned char *)address)[3] != 0x77)
        status = (NTSTATUS)0xc0012221;
    MmUnlockPages(locked);
    if (*(USHORT *)((unsigned char *)locked + 0x0a) & 0x0002)
        status = (NTSTATUS)0xc0000009;
    IoFreeMdl(locked);
    if (status)
        return status;
    status = test_executable_alias();
    if (status)
        return status;
    status = test_explicit_system_mapping();
    if (status)
        return status;
    status = test_partial_mdl();
    if (status)
        return status;
    *(void (**)(void *))((UCHAR *)driver_object + 0x68) = unload;
    return 0;
}
