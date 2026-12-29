// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef int32_t NTSTATUS;
__declspec(dllimport) uint64_t KeIpiGenericCall(uint64_t (*)(uint64_t), uint64_t);
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumberEx(void *);
__declspec(dllimport) uint64_t KeQueryGroupAffinity(uint16_t group);
__declspec(dllimport) void KeSetSystemAffinityThread(uint64_t mask);
__declspec(dllimport) void KeRevertToUserAffinityThread(void);
__declspec(dllimport) uint32_t KeQueryActiveProcessorCountEx(uint16_t);
struct processor_number { uint16_t group; uint8_t number, reserved; };
struct group_affinity { uint64_t mask; uint16_t group, reserved[3]; };
__declspec(dllimport) NTSTATUS KeGetProcessorNumberFromIndex(uint32_t,struct processor_number *);
__declspec(dllimport) uint32_t KeGetProcessorIndexFromNumber(const struct processor_number *);
__declspec(dllimport) void KeProcessorGroupAffinity(struct group_affinity *,uint32_t);
__declspec(dllimport) uint32_t KeQueryMaximumProcessorCountEx(uint16_t);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) uint8_t KeGetEffectiveIrql(void);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void *PsGetCurrentThreadId(void);
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t *);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **, uint32_t, const void *, void *, void *, void (*)(void *), void *);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, void *);
__declspec(dllimport) void ObfDereferenceObject(void *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, uint64_t, uint32_t);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);
static struct {
    _Alignas(8) uint8_t ready[0x18];
    volatile uint32_t stop;
    uint32_t running;
    uint32_t cpu, errors;
    void *thread;
} holder;
static struct {
    uint32_t arrived, finished, errors, count, caller;
    uint64_t processors;
    void *caller_thread;
    void *caller_id;
    uint64_t cookie;
    void *threads[64];
    void *(*raw_current_thread)(void);
} state;
static void unload(void *driver) { (void)driver; }
static void (*volatile relocation_anchor)(void *) = unload;

static NTSTATUS verify_processor_indexes(void)
{
    uint32_t maximum = KeQueryMaximumProcessorCountEx(0xffff);
    struct processor_number number = {0x1234,0x56,0x78};

    if (KeGetProcessorNumberFromIndex(0x500,&number) != (NTSTATUS)0xc000000d ||
        number.group != 0x1234 || number.number != 0x56 || number.reserved != 0x78 ||
        KeGetProcessorNumberFromIndex(UINT32_MAX,&number) != (NTSTATUS)0xc000000d ||
        number.group != 0x1234 || number.number != 0x56 || number.reserved != 0x78)
        return (NTSTATUS)0xc0020a20;
    for (uint32_t index=0;index<maximum;++index) {
        struct group_affinity affinity = {UINT64_MAX,0xffff,{1,2,3}};
        uint32_t current;

        if (KeGetProcessorNumberFromIndex(index,&number) || number.reserved ||
            number.number >= 64 || KeGetProcessorIndexFromNumber(&number) != index)
            return (NTSTATUS)0xc0020a21;
        KeProcessorGroupAffinity(&affinity,index);
        if (affinity.mask != (UINT64_C(1)<<number.number) ||
            affinity.group != number.group || affinity.reserved[0] ||
            affinity.reserved[1] || affinity.reserved[2])
            return (NTSTATUS)0xc0020a22;
        current=KeGetCurrentProcessorNumberEx(&number);
        if (KeGetProcessorIndexFromNumber(&number) != current)
            return (NTSTATUS)0xc0020a23;
    }
    return 0;
}

static uint64_t callback(uint64_t argument)
{
    uint32_t cpu = KeGetCurrentProcessorNumberEx(0);
    uint64_t cr8;
    uint64_t frequency;
    uint8_t *thread = KeGetCurrentThread();
    if (cpu < 64)
        state.threads[cpu] = thread;
    __asm__ volatile("mov %%cr8, %0" : "=r"(cr8));
    if (argument != state.cookie || KeGetCurrentIrql() != 14 || cr8 != 14 ||
        KeGetEffectiveIrql() != 0xf ||
        !thread || PsGetCurrentThreadId() != *(void **)(thread + 0x480) ||
        !KeQueryPerformanceCounter(&frequency) || !frequency || cpu >= 64 ||
        (cpu == state.caller && (thread != state.caller_thread ||
                                 PsGetCurrentThreadId() != state.caller_id)) ||
        (cpu == holder.cpu && thread != holder.thread))
        __atomic_fetch_add(&state.errors, 1, __ATOMIC_SEQ_CST);
    if (__atomic_fetch_or(&state.processors, UINT64_C(1) << (cpu & 63),
                          __ATOMIC_SEQ_CST) & (UINT64_C(1) << (cpu & 63)))
        __atomic_fetch_add(&state.errors, 1, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&state.arrived, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&state.arrived, __ATOMIC_SEQ_CST) < state.count)
        __asm__ volatile("pause");
    if (state.raw_current_thread() != thread)
        __atomic_fetch_add(&state.errors, 1, __ATOMIC_SEQ_CST);
    /* Volatile SIMD state must not leak into an interrupted host task. */
    __asm__ volatile("pcmpeqd %%xmm0, %%xmm0" : : : "xmm0");
    __atomic_fetch_add(&state.finished, 1, __ATOMIC_SEQ_CST);
    return argument ^ cpu;
}

static void hold_native_context(void *argument)
{
    uint64_t sentinel = UINT64_C(0x7654321012345678);
    KeSetSystemAffinityThread((uintptr_t)argument);
    holder.thread = KeGetCurrentThread();
    KeSetEvent(holder.ready, 0, 0);
    /* KeSetEvent crosses a scheduling boundary. Publish the CPU only after
     * resume, when this direct NT loop remains processor-pinned. */
    holder.cpu = KeGetCurrentProcessorNumberEx(0);
    __atomic_store_n(&holder.running, 1, __ATOMIC_RELEASE);
    __asm__ volatile("movq %0, %%xmm0" : : "r"(sentinel) : "xmm0");
    while (!holder.stop) {
        uint64_t observed;
        void *thread;
        __asm__ volatile("movq %%xmm0, %0" : "=r"(observed));
        __asm__ volatile("movq %%gs:0x188, %0" : "=r"(thread));
        if (observed != sentinel || thread != holder.thread)
            ++holder.errors;
        __asm__ volatile("pause");
    }
    if (KeGetCurrentThread() != holder.thread || KeGetCurrentIrql())
        ++holder.errors;
    KeRevertToUserAffinityThread();
    PsTerminateSystemThread(0);
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    void *handle = 0, *thread = 0;
    _Alignas(8) uint8_t scheduling_event[0x18];
    int64_t scheduling_interval = -10000;
    static const uint8_t read_thread[] = {
        0xf3, 0x0f, 0x1e, 0xfa,             /* ENDBR64 */
        0x65, 0x48, 0x8b, 0x04, 0x25,       /* MOV RAX, GS:[disp32] */
        0x88, 0x01, 0, 0,
        0xc3,                               /* RET */
    };
    const uint32_t code_tag = 0x4977744e;
    uint32_t caller_cpu;
    uint64_t caller_mask;
    uint64_t holder_mask;
    volatile uint8_t *code = 0;
    NTSTATUS status;

    (void)registry;
    status = verify_processor_indexes();
    if (status)
        return status;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020a00;
    caller_cpu = KeGetCurrentProcessorNumberEx(0);
    if (caller_cpu >= 64)
        return (NTSTATUS)0xc0020a02;
    caller_mask = UINT64_C(1) << caller_cpu;
    holder_mask = KeQueryGroupAffinity(0) & ~caller_mask;
    if (!holder_mask)
        return (NTSTATUS)0xc0020a02;
    /* Keep the non-preemptible holder on a peer. Otherwise it can start on
     * the caller's CPU while the caller is crossing a scheduling boundary. */
    holder_mask &= -holder_mask;
    KeSetSystemAffinityThread(caller_mask);
    holder.stop = holder.errors = holder.running = 0;
    KeInitializeEvent(holder.ready, 0, 0);
    KeInitializeEvent(scheduling_event, 0, 0);
    status = PsCreateSystemThread(&handle, 0x1fffff, 0, 0, 0,
                                  hold_native_context, (void *)(uintptr_t)holder_mask);
    if (status < 0) {
        KeRevertToUserAffinityThread();
        return status;
    }
    status = ObReferenceObjectByHandle(handle, 0x100000, 0, 0, &thread, 0);
    if (status < 0) {
        holder.stop = 1;
        ZwClose(handle);
        KeRevertToUserAffinityThread();
        return status;
    }
    status = KeWaitForSingleObject(holder.ready, 0, 0, 0, 0);
    if (status)
        goto cleanup;
    while (!__atomic_load_n(&holder.running, __ATOMIC_ACQUIRE))
        KeWaitForSingleObject(scheduling_event, 0, 0, 0, &scheduling_interval);
    code = ExAllocatePoolWithTag(0, sizeof(read_thread), code_tag);
    if (!code) {
        status = (NTSTATUS)0xc0020a04;
        goto cleanup;
    }
    for (unsigned int index = 0; index < sizeof(read_thread); ++index)
        code[index] = read_thread[index];
    state.raw_current_thread = (void *)code;
    if (state.raw_current_thread() != KeGetCurrentThread()) {
        status = (NTSTATUS)0xc0020a05;
        goto cleanup;
    }
    for (unsigned iteration = 0; iteration < 12; ++iteration) {
        uint8_t previous = KfRaiseIrql(iteration & 1 ? 2 : 0);
        state.arrived = state.finished = state.errors = 0;
        state.processors = 0;
        state.count = KeQueryActiveProcessorCountEx(0xffff);
        state.caller = KeGetCurrentProcessorNumberEx(0);
        state.caller_thread = KeGetCurrentThread();
        state.caller_id = PsGetCurrentThreadId();
        state.cookie = UINT64_C(0x1234567887654321) + iteration;
        uint64_t result = KeIpiGenericCall(callback, state.cookie);
        uint8_t after = KeGetCurrentIrql();
        KeLowerIrql(previous);
        if (state.errors || state.arrived != state.count ||
            state.finished != state.count ||
            __builtin_popcountll(state.processors) != state.count ||
            result != (state.cookie ^ state.caller) ||
            after != (iteration & 1 ? 2 : 0) ||
            KeGetCurrentThread() != state.caller_thread ||
            PsGetCurrentThreadId() != state.caller_id)
            status = (NTSTATUS)0xc0020a01;
        if (status) {
            DbgPrintEx(77, 0, "IPI fixture failed iteration=%u errors=%u arrived=%u finished=%u count=%u mask=%llx result=%llx caller=%u holder_cpu=%u holder_thread=%p observed=%p\n",
                iteration, state.errors, state.arrived, state.finished,
                state.count, state.processors, result, state.caller,
                holder.cpu, holder.thread, state.threads[holder.cpu & 63]);
            for (unsigned cpu = 0; cpu < state.count && cpu < 64; ++cpu)
                DbgPrintEx(77, 0, "IPI fixture CPU=%u thread=%p\n", cpu, state.threads[cpu]);
            break;
        }
    }
cleanup:
    if (code)
        ExFreePoolWithTag((void *)code, code_tag);
    holder.stop = 1;
    if (KeWaitForSingleObject(thread, 0, 0, 0, 0) || holder.errors)
        status = (NTSTATUS)0xc0020a03;
    ObfDereferenceObject(thread);
    ZwClose(handle);
    KeRevertToUserAffinityThread();
    return status;
}
