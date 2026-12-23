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
__declspec(dllimport) void *ExAllocatePoolWithTagPriority(
    ULONG pool_type, unsigned long long size, ULONG tag, ULONG priority);
__declspec(dllimport) void ExFreePoolWithTag(void *allocation, ULONG tag);
__declspec(dllimport) void ExInitializePagedLookasideList(
    void *list, void *allocate, void *free, ULONG flags,
    unsigned long long size, ULONG tag, USHORT depth);
__declspec(dllimport) void ExDeletePagedLookasideList(void *list);
__declspec(dllimport) void *ExpInterlockedPopEntrySList(void *list_head);
__declspec(dllimport) void *ExpInterlockedPushEntrySList(void *list_head,
                                                          void *entry);
__declspec(dllimport) USHORT ExQueryDepthSList(void *list_head);
__declspec(dllimport) void KeRaiseIrql(UCHAR new_irql, UCHAR *old_irql);
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR new_irql);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);

#define POOL_PAGED 0x1
#define POOL_RAISE_IF_FAILURE 0x10
#define POOL_NX 0x200
#define TEST_TAG 0x54534f54
#define TEST_PRIORITY_COUNT 10

/* No PE executable section contains this routine. The first call uses a
 * copied GS load and the second executes the same bytes after a write. */
static const UCHAR kpcr_load_code[] = {
    0xf3, 0x0f, 0x1e, 0xfa,             /* ENDBR64 */
    0x65, 0x48, 0x8b, 0x04, 0x25,       /* MOV RAX, GS:[disp32] */
    0x18, 0, 0, 0,
    0xc3,                               /* RET */
};

static int test_generated_gs_code(void *allocation)
{
    unsigned long long (*routine)(void) = allocation;
    volatile UCHAR *code = allocation;
    unsigned long long self, prcb;

    __asm__ volatile("movq %%gs:0x18, %0\n\tmovq %%gs:0x20, %1"
                     : "=r"(self), "=r"(prcb));
    for (unsigned int index = 0; index < sizeof(kpcr_load_code); ++index)
        code[index] = kpcr_load_code[index];
    if (!self || !prcb || routine() != self)
        return 0;
    code[9] = 0x20;
    return routine() == prcb;
}

struct test_slist_header {
    unsigned long long sequence_and_depth;
    unsigned long long next_entry;
};

struct test_list_entry {
    void *forward;
    void *backward;
};

struct test_paged_lookaside {
    struct test_slist_header list_head;
    USHORT depth;
    USHORT maximum_depth;
    ULONG total_allocates;
    ULONG allocate_misses;
    ULONG total_frees;
    ULONG free_misses;
    ULONG pool_type;
    ULONG tag;
    ULONG size;
    void *allocate;
    void *free;
    struct test_list_entry global_entry;
    ULONG last_total_allocates;
    ULONG last_allocate_misses;
    ULONG future[2];
} __attribute__((aligned(16)));

typedef char test_paged_lookaside_size_check[
    sizeof(struct test_paged_lookaside) == 0x60 ? 1 : -1];

static void *lookaside_allocate(struct test_paged_lookaside *lookaside)
{
    void *entry;

    ++lookaside->total_allocates;
    entry = ExpInterlockedPopEntrySList(&lookaside->list_head);
    if (entry)
        return entry;
    ++lookaside->allocate_misses;
    return ((void *(*)(ULONG, unsigned long long, ULONG))lookaside->allocate)(
        lookaside->pool_type, lookaside->size, lookaside->tag);
}

static void lookaside_free(struct test_paged_lookaside *lookaside,
                           void *entry)
{
    ++lookaside->total_frees;
    if (ExQueryDepthSList(&lookaside->list_head) >= lookaside->depth) {
        ++lookaside->free_misses;
        ((void (*)(void *))lookaside->free)(entry);
    } else {
        ExpInterlockedPushEntrySList(&lookaside->list_head, entry);
    }
}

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
    void *priority_allocation;
    void *zero_size_allocation;
    struct test_paged_lookaside paged_lookaside = { };
    UCHAR old_irql;
    UCHAR apc_irql;
    ULONG (*generated_routine)(void);
    static const ULONG priorities[TEST_PRIORITY_COUNT] = {
        0, 8, 9, 16, 24, 25, 32, 40, 41, 0xffffffffU
    };
    ULONG caught_status = 0;

    (void)driver_object;
    (void)registry_path;
    if (!force_base_relocation)
        return (NTSTATUS)0xc0000010L;
    if ((unsigned long long)ExAllocatePoolWithTag(7, 16, TEST_TAG) !=
            0x00000000c000000dULL)
        return (NTSTATUS)0xc0000008L;
    zero_size_allocation = ExAllocatePoolWithTag(POOL_NX, 0, TEST_TAG);
    if (!zero_size_allocation)
        return (NTSTATUS)0xc0000009L;
    ExFreePoolWithTag(zero_size_allocation, TEST_TAG);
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

    ExInitializePagedLookasideList(&paged_lookaside, 0, 0, 0,
                                   64, TEST_TAG, 1);
    if (paged_lookaside.pool_type != POOL_PAGED ||
        paged_lookaside.tag != TEST_TAG || paged_lookaside.size != 64 ||
        paged_lookaside.maximum_depth != 0x100 ||
        paged_lookaside.depth != 4 ||
        !paged_lookaside.allocate || !paged_lookaside.free ||
        ExQueryDepthSList(&paged_lookaside.list_head) != 0)
        return (NTSTATUS)0xc0000015L;
    void *lookaside_entry = lookaside_allocate(&paged_lookaside);
    if (!lookaside_entry || paged_lookaside.total_allocates != 1 ||
        paged_lookaside.allocate_misses != 1)
        return (NTSTATUS)0xc0000016L;
    ((UCHAR *)lookaside_entry)[63] = 0x4d;
    lookaside_free(&paged_lookaside, lookaside_entry);
    if (paged_lookaside.total_frees != 1 || paged_lookaside.free_misses ||
        ExQueryDepthSList(&paged_lookaside.list_head) != 1)
        return (NTSTATUS)0xc0000017L;
    if (lookaside_allocate(&paged_lookaside) != lookaside_entry ||
        ((UCHAR *)lookaside_entry)[63] != 0x4d ||
        paged_lookaside.total_allocates != 2 ||
        paged_lookaside.allocate_misses != 1)
        return (NTSTATUS)0xc0000018L;
    lookaside_free(&paged_lookaside, lookaside_entry);
    ExDeletePagedLookasideList(&paged_lookaside);
    if (ExQueryDepthSList(&paged_lookaside.list_head) != 0)
        return (NTSTATUS)0xc0000019L;

    for (ULONG index = 0; index < TEST_PRIORITY_COUNT; ++index) {
        priority_allocation = ExAllocatePoolWithTagPriority(
            POOL_NX, 0xfe0, TEST_TAG, priorities[index]);
        if (!priority_allocation)
            return (NTSTATUS)(0xc0000020L + index);
        ((UCHAR *)priority_allocation)[0xfdf] = (UCHAR)(0x60 + index);
        if (((UCHAR *)priority_allocation)[0xfdf] != (UCHAR)(0x60 + index))
            return (NTSTATUS)(0xc0000030L + index);
        ExFreePoolWithTag(priority_allocation, TEST_TAG);

        priority_allocation = ExAllocatePoolWithTagPriority(
            POOL_NX, 0xfe1, TEST_TAG, priorities[index]);
        if (!priority_allocation)
            return (NTSTATUS)(0xc0000040L + index);
        ((UCHAR *)priority_allocation)[0xfe0] = (UCHAR)(0x70 + index);
        if (((UCHAR *)priority_allocation)[0xfe0] != (UCHAR)(0x70 + index))
            return (NTSTATUS)(0xc0000050L + index);
        ExFreePoolWithTag(priority_allocation, TEST_TAG);
    }

    priority_allocation = ExAllocatePoolWithTagPriority(
        POOL_NX, 0, TEST_TAG, 0);
    if (!priority_allocation)
        return (NTSTATUS)0xc0000062L;
    ((UCHAR *)priority_allocation)[0] = 0x5a;
    if (((UCHAR *)priority_allocation)[0] != 0x5a)
        return (NTSTATUS)0xc0000063L;
    ExFreePoolWithTag(priority_allocation, TEST_TAG);

    priority_allocation = ExAllocatePoolWithTagPriority(
        POOL_NX, ~0ULL, TEST_TAG, 32);
    if (priority_allocation)
        return (NTSTATUS)0xc0000060L;
    __try {
        priority_allocation = ExAllocatePoolWithTagPriority(
            POOL_NX | POOL_RAISE_IF_FAILURE, ~0ULL, TEST_TAG, 32);
        if (priority_allocation)
            ExFreePoolWithTag(priority_allocation, TEST_TAG);
    } __except (1) {
        caught_status = (ULONG)_exception_code();
    }
    if (caught_status != 0xc000009aU)
        return (NTSTATUS)0xc0000061L;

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
        generated_routine() != 0x12345678U ||
        !test_generated_gs_code(atomic_executable)) {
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
