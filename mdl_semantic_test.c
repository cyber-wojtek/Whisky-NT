/* SPDX-License-Identifier: GPL-2.0 */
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
__declspec(dllimport) void IoFreeMdl(void *mdl);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(void *mdl);
__declspec(dllimport) void MmProbeAndLockPages(void *mdl, UCHAR access_mode,
                                               ULONG operation);
__declspec(dllimport) void MmUnlockPages(void *mdl);
__declspec(dllimport) void *MmGetSystemAddressForMdlSafe(void *mdl,
                                                          ULONG priority);

static unsigned char source_buffer[64] __attribute__((aligned(16))) = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
};
static unsigned char irp[0xd0] __attribute__((aligned(16)));
static void *volatile force_base_relocation = &source_buffer;

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    void *first;
    void *second;
    void *locked;
    void *address;

    (void)driver_object;
    (void)registry_path;
    if (force_base_relocation != &source_buffer)
        return (NTSTATUS)0xc0000010;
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
    IoFreeMdl(first);
    if (*(void **)(irp + 0x08) != first)
        return (NTSTATUS)0xc0000005;
    IoFreeMdl(second);

    locked = IoAllocateMdl(source_buffer + 3, 20, 0, 0, 0);
    if (!locked)
        return (NTSTATUS)0xc0000006;
    MmProbeAndLockPages(locked, 0, 1);
    if (!(*(USHORT *)((unsigned char *)locked + 0x0a) & 0x0002))
        return (NTSTATUS)0xc0000007;
    address = MmGetSystemAddressForMdlSafe(locked, 0);
    if (!address || ((unsigned char *)address)[0] != 0x44 ||
        ((unsigned char *)address)[3] != 0x77)
        return (NTSTATUS)0xc0000008;
    MmUnlockPages(locked);
    if (*(USHORT *)((unsigned char *)locked + 0x0a) & 0x0002)
        return (NTSTATUS)0xc0000009;
    IoFreeMdl(locked);
    return 0;
}
