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

__declspec(dllimport) void *ExAllocatePoolWithTag(ULONG pool_type,
                                                   unsigned long long size,
                                                   ULONG tag);
__declspec(dllimport) void ExFreePoolWithTag(void *allocation, ULONG tag);
__declspec(dllimport) void KeRaiseIrql(UCHAR new_irql, UCHAR *old_irql);
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR new_irql);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);

#define POOL_PAGED 0x1
#define POOL_RAISE_IF_FAILURE 0x10
#define POOL_NX 0x200
#define TEST_TAG 0x54534f54

static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&force_base_relocation;

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    void *paged;
    void *raised_nx;
    void *large;
    void *atomic_nx;
    void *atomic_large_nx;
    void *atomic_executable;
    void *passive_executable;
    UCHAR old_irql;
    UCHAR apc_irql;
    ULONG (*generated_routine)(void);

    (void)driver_object;
    (void)registry_path;
    if (!force_base_relocation)
        return (NTSTATUS)0xc0000010L;
    if ((unsigned long long)ExAllocatePoolWithTag(7, 16, TEST_TAG) !=
            0x00000000c000000dULL ||
        ExAllocatePoolWithTag(POOL_NX, 0, TEST_TAG) != 0)
        return (NTSTATUS)0xc0000008L;
    paged = ExAllocatePoolWithTag(POOL_PAGED, 37, TEST_TAG);
    raised_nx = ExAllocatePoolWithTag(POOL_NX | POOL_RAISE_IF_FAILURE,
                                      91, TEST_TAG);
    large = ExAllocatePoolWithTag(POOL_NX, 8193, TEST_TAG);
    passive_executable = ExAllocatePoolWithTag(0, 64, TEST_TAG);
    if (!paged || !raised_nx || !large || !passive_executable)
        return (NTSTATUS)0xc0000001L;
    if (((unsigned long long)large & 0xfffULL) != 0)
        return (NTSTATUS)0xc0000002L;
    ((UCHAR *)paged)[36] = 0x31;
    ((UCHAR *)raised_nx)[90] = 0x52;
    ((UCHAR *)large)[8192] = 0x73;
    if (((UCHAR *)paged)[36] != 0x31 ||
        ((UCHAR *)raised_nx)[90] != 0x52 ||
        ((UCHAR *)large)[8192] != 0x73)
        return (NTSTATUS)0xc0000003L;
    ExFreePoolWithTag(raised_nx, TEST_TAG);
    ExFreePoolWithTag(paged, TEST_TAG);

    KeRaiseIrql(2, &old_irql);
    if (old_irql != 0 || KeGetCurrentIrql() != 2)
        return (NTSTATUS)0xc0000004L;
    ExFreePoolWithTag(passive_executable, TEST_TAG);
    ExFreePoolWithTag(large, TEST_TAG);
    if (KeGetCurrentIrql() != 2)
        return (NTSTATUS)0xc000000dL;
    atomic_nx = ExAllocatePoolWithTag(POOL_NX, 64, TEST_TAG);
    atomic_large_nx = ExAllocatePoolWithTag(POOL_NX, 8193, TEST_TAG);
    atomic_executable = ExAllocatePoolWithTag(0, 64, TEST_TAG);
    if (!atomic_nx || !atomic_large_nx || !atomic_executable) {
        ExFreePoolWithTag(atomic_executable, TEST_TAG);
        ExFreePoolWithTag(atomic_large_nx, TEST_TAG);
        ExFreePoolWithTag(atomic_nx, TEST_TAG);
        KeLowerIrql(old_irql);
        return (NTSTATUS)0xc0000005L;
    }
    ((UCHAR *)atomic_nx)[63] = 0x29;
    ((UCHAR *)atomic_large_nx)[8192] = 0x3c;
    ((UCHAR *)atomic_executable)[0] = 0xf3; /* endbr64 */
    ((UCHAR *)atomic_executable)[1] = 0x0f;
    ((UCHAR *)atomic_executable)[2] = 0x1e;
    ((UCHAR *)atomic_executable)[3] = 0xfa;
    ((UCHAR *)atomic_executable)[4] = 0xb8; /* mov eax, imm32 */
    ((UCHAR *)atomic_executable)[5] = 0x78;
    ((UCHAR *)atomic_executable)[6] = 0x56;
    ((UCHAR *)atomic_executable)[7] = 0x34;
    ((UCHAR *)atomic_executable)[8] = 0x12;
    ((UCHAR *)atomic_executable)[9] = 0xc3; /* ret */
    generated_routine = (ULONG (*)(void))atomic_executable;
    if (((unsigned long long)atomic_large_nx & 0xfffULL) != 0 ||
        ((UCHAR *)atomic_nx)[63] != 0x29 ||
        ((UCHAR *)atomic_large_nx)[8192] != 0x3c ||
        generated_routine() != 0x12345678U) {
        ExFreePoolWithTag(atomic_executable, TEST_TAG);
        ExFreePoolWithTag(atomic_large_nx, TEST_TAG);
        ExFreePoolWithTag(atomic_nx, TEST_TAG);
        KeLowerIrql(old_irql);
        return (NTSTATUS)0xc0000006L;
    }
    ExFreePoolWithTag(atomic_executable, TEST_TAG);
    ExFreePoolWithTag(atomic_large_nx, TEST_TAG);
    ExFreePoolWithTag(atomic_nx, TEST_TAG);
    KeLowerIrql(old_irql);
    if (KeGetCurrentIrql() != 0)
        return (NTSTATUS)0xc0000007L;
    old_irql = KeRaiseIrqlToDpcLevel();
    if (old_irql != 0 || KeGetCurrentIrql() != 2) {
        KeLowerIrql(old_irql);
        return (NTSTATUS)0xc0000009L;
    }
    KeLowerIrql(old_irql);
    if (KeGetCurrentIrql() != 0)
        return (NTSTATUS)0xc000000aL;
    KeRaiseIrql(15, &old_irql);
    if (old_irql != 0 || KeGetCurrentIrql() != 15) {
        KeLowerIrql(old_irql);
        return (NTSTATUS)0xc000000bL;
    }
    KeLowerIrql(old_irql);
    if (KeGetCurrentIrql() != 0)
        return (NTSTATUS)0xc000000cL;
    KeRaiseIrql(1, &old_irql);
    if (old_irql != 0 || KeGetCurrentIrql() != 1)
        return (NTSTATUS)0xc000000eL;
    paged = ExAllocatePoolWithTag(POOL_PAGED, 8193, TEST_TAG);
    if (!paged)
        return (NTSTATUS)0xc000000fL;
    ((volatile UCHAR *)paged)[8192] = 0x5a;
    apc_irql = KeRaiseIrqlToDpcLevel();
    if (apc_irql != 1 || KeGetCurrentIrql() != 2)
        return (NTSTATUS)0xc0000011L;
    KeLowerIrql(apc_irql);
    if (KeGetCurrentIrql() != 1 || ((volatile UCHAR *)paged)[8192] != 0x5a)
        return (NTSTATUS)0xc0000012L;
    ExFreePoolWithTag(paged, TEST_TAG);
    if (KeGetCurrentIrql() != 1)
        return (NTSTATUS)0xc0000013L;
    KeLowerIrql(old_irql);
    if (KeGetCurrentIrql() != 0)
        return (NTSTATUS)0xc0000014L;
    return 0;
}
