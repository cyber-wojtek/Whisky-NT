// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef uint32_t status_t;
typedef uintptr_t handle_t;
struct oa {
    uint32_t length, pad;
    handle_t root;
    void *name;
    uint32_t flags, reserved;
    void *sd, *qos;
};
extern void *PsGetCurrentProcess(void);
extern void *KeGetCurrentThread(void);
extern uintptr_t PsGetCurrentProcessId(void);
extern intptr_t ObfReferenceObject(void *);
extern void ObfDereferenceObject(void *);
extern status_t PsSetCreateProcessNotifyRoutine(void (*)(uintptr_t, uintptr_t, uint8_t), uint8_t);
extern status_t ZwAlpcCreatePort(handle_t *, const struct oa *, const void *);
extern status_t ZwAlpcCreateResourceReserve(handle_t, uint32_t, uintptr_t, uint32_t *);
extern status_t ZwAlpcDeleteResourceReserve(handle_t, uint32_t, uint32_t);
extern status_t ZwClose(handle_t);
extern status_t KeDelayExecutionThread(uint8_t, uint8_t, const int64_t *);
extern status_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

static const struct oa kernel = {48, 0, 0, 0, 0x200, 0, 0, 0};
static const uint64_t settings[9] = {0, 0, 512, 0, 0, 0, 65536};
static const int64_t tick = -100000;
static uint8_t *parent, *child, *block;
static unsigned ready;
static status_t child_status;
static handle_t late_port;
static uint32_t late_id;
static uintptr_t child_id;
static void *exit_thread, *exit_process;

static uint64_t word(const void *p, unsigned offset)
{
    return __atomic_load_n((const uint64_t *)((const uint8_t *)p + offset), __ATOMIC_ACQUIRE);
}

static uint32_t count(unsigned offset)
{
    return __atomic_load_n((const uint32_t *)(block + offset), __ATOMIC_ACQUIRE);
}

static status_t reserves(uint8_t *process, unsigned number)
{
    handle_t port = 0;
    uint32_t ids[8];
    uint64_t before = word(process, 0x478), shared = word(block, 0x80);
    uint64_t cache = word(process, 0x818);
    status_t status = ZwAlpcCreatePort(&port, &kernel, settings);
    if (status)
        return status;
    if (before || cache) {
        status = 0xc1310010;
        goto done;
    }
    for (unsigned i = 0; i < number; ++i)
        if ((status = ZwAlpcCreateResourceReserve(port, 0, 40, &ids[i])))
            goto done;
    if (word(process, 0x478) != number * 0x340 ||
        word(block, 0x80) != shared + number * 0x340 ||
        word(process, 0x488) < number * 0x340 ||
        word(block, 0x88) < shared + number * 0x340) {
        status = 0xc1310011;
        goto done;
    }
    for (unsigned i = 0; i < number; ++i) {
        if ((status = ZwAlpcDeleteResourceReserve(port, 0, ids[i])))
            goto done;
        if (cache + 0x340 < 4096)
            cache += 0x340;
    }
    if (word(process, 0x818) != cache || word(process, 0x478) != cache ||
        word(block, 0x80) != shared + cache) {
        status = 0xc1310012;
        goto done;
    }
    /* Failed output publication must return the two actual charges and
     * leave the existing cached credit available for the next reserve. */
    if (ZwAlpcCreateResourceReserve(port, 0, 40, 0) != 0xc0000005 ||
        word(process, 0x818) != cache || word(process, 0x478) != cache ||
        word(block, 0x80) != shared + cache) {
        status = 0xc1310013;
        goto done;
    }
    if ((status = ZwAlpcCreateResourceReserve(port, 0, 40, &ids[0])) ||
        (status = ZwAlpcDeleteResourceReserve(port, 0, ids[0])))
        goto done;
    if (word(process, 0x818) != cache || word(process, 0x478) != cache ||
        word(block, 0x80) != shared + cache)
        status = 0xc1310014;
    DbgPrintEx(0, 0, "W131 reserves=%u cache=%llx usage=%llx shared_delta=%llx status=%08x\n",
               number, cache, word(process, 0x478), word(block, 0x80) - shared, status);
done:
    ZwClose(port);
    return status;
}

static void notify(uintptr_t creator, uintptr_t id, uint8_t create)
{
    (void)creator;
    if (!create && id == child_id) {
        void *thread = KeGetCurrentThread();

        ObfReferenceObject(thread);
        exit_process = PsGetCurrentProcess();
        __atomic_store_n(&exit_thread, thread, __ATOMIC_RELEASE);
        return;
    }
    if (!create || !__atomic_load_n(&ready, __ATOMIC_ACQUIRE) ||
        id != PsGetCurrentProcessId() || child)
        return;
    child = PsGetCurrentProcess();
    child_id = id;
    ObfReferenceObject(child);
    child_status = child == parent || word(child, 0x568) != (uintptr_t)block ?
                   0xc1310020 : reserves(child, 2);
    if (!child_status)
        child_status = ZwAlpcCreatePort(&late_port, &kernel, settings);
    if (!child_status)
        child_status = ZwAlpcCreateResourceReserve(late_port, 0, 40, &late_id);
    if (!child_status && (word(child, 0x818) != 0x340 || word(child, 0x478) != 0x680))
        child_status = 0xc1310025;
    DbgPrintEx(0, 0, "W131 child retained id=%llx cache=%llx status=%08x\n",
               id, word(child, 0x818), child_status);
    __atomic_store_n(&ready, 2, __ATOMIC_RELEASE);
}

static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

status_t DriverEntry(void *driver, void *registry)
{
    uint32_t references, processes;
    status_t status;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = anchor;
    parent = PsGetCurrentProcess();
    block = (void *)(uintptr_t)word(parent, 0x568);
    if (!block)
        return 0xc1310001;
    if (word(block, 0x40) != UINT64_MAX || word(block, 0xc0) != UINT64_MAX)
        return 0xc1310002;
    status = reserves(parent, 8);
    if (status)
        return status;
    references = count(0x200);
    processes = count(0x204);
    status = PsSetCreateProcessNotifyRoutine(notify, 0);
    if (status)
        return status;
    __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
    DbgPrintEx(0, 0, "W131 ready references=%u processes=%u\n", references, processes);
    for (unsigned i = 0; i < 1000 && __atomic_load_n(&ready, __ATOMIC_ACQUIRE) != 2; ++i)
        KeDelayExecutionThread(0, 0, &tick);
    if (!child || child_status) {
        status = child ? child_status : 0xc1310021;
        goto done;
    }
    for (unsigned i = 0; i < 1000 && word(child, 0x818); ++i)
        KeDelayExecutionThread(0, 0, &tick);
    if (word(child, 0x818) || word(child, 0x478) != 0x340 ||
        word(block, 0x80) != word(parent, 0x818) + 0x340 ||
        count(0x204) != processes || count(0x200) != references + 1) {
        status = 0xc1310022;
        goto done;
    }
    DbgPrintEx(0, 0, "W131 exited retained cache=0 usage=340 references=%u processes=%u\n",
               count(0x200), count(0x204));
    status = ZwAlpcDeleteResourceReserve(late_port, 0, late_id);
    if (status || word(child, 0x818) != 0x340 || word(child, 0x478) != 0x340 ||
        word(block, 0x80) != word(parent, 0x818) + 0x340) {
        status = 0xc1310026;
        goto done;
    }
    ZwClose(late_port);
    late_port = 0;
    DbgPrintEx(0, 0, "W131 late return cache=340 usage=340 references=%u processes=%u\n",
               count(0x200), count(0x204));
    /* The process-exit notification used a temporary host-worker context.
     * Its thread remains valid through an independent native reference. */
    for (unsigned i = 0; i < 1000 && !__atomic_load_n(&exit_thread, __ATOMIC_ACQUIRE); ++i)
        KeDelayExecutionThread(0, 0, &tick);
    if (!exit_thread || word(exit_thread, 0xb8) != (uintptr_t)exit_process ||
        word(exit_process, 0x440) != 4) {
        status = 0xc1310027;
        goto done;
    }
    ObfReferenceObject(exit_thread);
    ObfDereferenceObject(exit_thread);
    DbgPrintEx(0, 0, "W131 retained callback thread System process=4 valid=1\n");
    ObfDereferenceObject(exit_thread);
    exit_thread = 0;
    ObfDereferenceObject(child);
    child = 0;
    for (unsigned i = 0; i < 1000 && count(0x200) != references; ++i)
        KeDelayExecutionThread(0, 0, &tick);
    if (count(0x200) != references || count(0x204) != processes ||
        word(block, 0x80) != word(parent, 0x818))
        status = 0xc1310023;
done:
    __atomic_store_n(&ready, 0, __ATOMIC_RELEASE);
    if (PsSetCreateProcessNotifyRoutine(notify, 1) && !status)
        status = 0xc1310024;
    if (child)
        ObfDereferenceObject(child);
    if (late_port)
        ZwClose(late_port);
    if (exit_thread)
        ObfDereferenceObject(exit_thread);
    DbgPrintEx(0, 0, "W131 complete status=%08x references=%u processes=%u\n",
               status, count(0x200), count(0x204));
    return status;
}

#define CONTENDERS 4
#define QUOTA_ROUNDS 128
struct contender {
    uint8_t *process;
    status_t status;
    unsigned phase;
};
static struct contender contenders[CONTENDERS];
static unsigned contender_count, contender_gate;

static int gate(unsigned value)
{
    for (unsigned i = 0; i < 1000; ++i) {
        if (__atomic_load_n(&contender_gate, __ATOMIC_ACQUIRE) >= value)
            return 1;
        KeDelayExecutionThread(0, 0, &tick);
    }
    return 0;
}

static void concurrent_notify(uintptr_t creator, uintptr_t id, uint8_t create)
{
    struct contender *state;
    handle_t port = 0;
    uint32_t ids[8];
    unsigned index, made = 0;
    (void)creator;
    if (!create || id != PsGetCurrentProcessId())
        return;
    index = __atomic_fetch_add(&contender_count, 1, __ATOMIC_RELAXED);
    if (index >= CONTENDERS)
        return;
    state = &contenders[index];
    state->process = PsGetCurrentProcess();
    ObfReferenceObject(state->process);
    if (word(state->process, 0x568) != (uintptr_t)block ||
        word(state->process, 0x478) || word(state->process, 0x818))
        state->status = 0xc1310030;
    if (!state->status)
        state->status = ZwAlpcCreatePort(&port, &kernel, settings);
    __atomic_store_n(&state->phase, 1, __ATOMIC_RELEASE);
    if (!gate(1) && !state->status)
        state->status = 0xc1310031;
    for (unsigned round = 0; !state->status && round <= QUOTA_ROUNDS; ++round) {
        for (made = 0; made < 8; ++made) {
            state->status = ZwAlpcCreateResourceReserve(port, 0, 40, &ids[made]);
            if (state->status)
                break;
        }
        if (state->status || round == QUOTA_ROUNDS)
            break;
        while (made) {
            status_t result = ZwAlpcDeleteResourceReserve(port, 0, ids[--made]);
            if (result && !state->status)
                state->status = result;
        }
        KeDelayExecutionThread(0, 0, &tick);
    }
    __atomic_store_n(&state->phase, 2, __ATOMIC_RELEASE);
    if (!gate(2) && !state->status)
        state->status = 0xc1310032;
    while (made) {
        status_t result = ZwAlpcDeleteResourceReserve(port, 0, ids[--made]);
        if (result && !state->status)
            state->status = result;
    }
    if (port)
        ZwClose(port);
    __atomic_store_n(&state->phase, 3, __ATOMIC_RELEASE);
}

static int all_at(unsigned phase)
{
    for (unsigned wait = 0; wait < 1000; ++wait) {
        unsigned ready_count = 0;
        for (unsigned i = 0; i < CONTENDERS; ++i)
            ready_count += __atomic_load_n(&contenders[i].phase, __ATOMIC_ACQUIRE) >= phase;
        if (ready_count == CONTENDERS)
            return 1;
        KeDelayExecutionThread(0, 0, &tick);
    }
    return 0;
}

status_t ConcurrentEntry(void *driver, void *registry)
{
    uint32_t references, processes;
    status_t status;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = anchor;
    parent = PsGetCurrentProcess();
    block = (void *)(uintptr_t)word(parent, 0x568);
    if (!block || word(block, 0x80))
        return 0xc1310033;
    references = count(0x200);
    processes = count(0x204);
    status = PsSetCreateProcessNotifyRoutine(concurrent_notify, 0);
    if (status)
        return status;
    DbgPrintEx(0, 0, "W131 concurrent ready children=4 rounds=128\n");
    if (!all_at(1)) {
        status = 0xc1310034;
        goto done_concurrent;
    }
    __atomic_store_n(&contender_gate, 1, __ATOMIC_RELEASE);
    if (!all_at(2)) {
        status = 0xc1310035;
        goto done_concurrent;
    }
    for (unsigned i = 0; i < CONTENDERS; ++i)
        if (contenders[i].status || word(contenders[i].process, 0x478) != 0x1a00 ||
            word(contenders[i].process, 0x488) != 0x1a00 ||
            word(contenders[i].process, 0x818)) {
            status = 0xc1310036;
            goto done_concurrent;
        }
    if (word(block, 0x80) != CONTENDERS * 0x1a00 ||
        word(block, 0x88) != CONTENDERS * 0x1a00 ||
        count(0x200) != references + CONTENDERS ||
        count(0x204) != processes + CONTENDERS) {
        status = 0xc1310037;
        goto done_concurrent;
    }
    DbgPrintEx(0, 0, "W131 concurrent held usage=6800 peak=6800 processes=4 rounds=128\n");
    __atomic_store_n(&contender_gate, 2, __ATOMIC_RELEASE);
    if (!all_at(3)) {
        status = 0xc1310038;
        goto done_concurrent;
    }
    for (unsigned i = 0; i < CONTENDERS; ++i)
        if (contenders[i].status || word(contenders[i].process, 0x478) != 0xd00 ||
            word(contenders[i].process, 0x818) != 0xd00) {
            status = 0xc1310039;
            goto done_concurrent;
        }
    if (word(block, 0x80) != CONTENDERS * 0xd00) {
        status = 0xc131003a;
        goto done_concurrent;
    }
    DbgPrintEx(0, 0, "W131 concurrent retire usage=3400 cache=d00 children=4\n");
    for (unsigned wait = 0; wait < 1000 && count(0x204) != processes; ++wait)
        KeDelayExecutionThread(0, 0, &tick);
    if (count(0x204) != processes || count(0x200) != references + CONTENDERS ||
        word(block, 0x80)) {
        status = 0xc131003b;
        goto done_concurrent;
    }
    for (unsigned i = 0; i < CONTENDERS; ++i)
        if (word(contenders[i].process, 0x478) || word(contenders[i].process, 0x818)) {
            status = 0xc131003c;
            goto done_concurrent;
        }
    DbgPrintEx(0, 0, "W131 concurrent exited retained=4 usage=0 processes=baseline\n");
done_concurrent:
    __atomic_store_n(&contender_gate, 2, __ATOMIC_RELEASE);
    if (PsSetCreateProcessNotifyRoutine(concurrent_notify, 1) && !status)
        status = 0xc131003d;
    for (unsigned i = 0; i < CONTENDERS; ++i)
        if (contenders[i].process)
            ObfDereferenceObject(contenders[i].process);
    for (unsigned wait = 0; wait < 1000 && count(0x200) != references; ++wait)
        KeDelayExecutionThread(0, 0, &tick);
    if (!status && count(0x200) != references)
        status = 0xc131003e;
    DbgPrintEx(0, 0, "W131 concurrent complete status=%08x references=%u processes=%u\n",
               status, count(0x200), count(0x204));
    return status;
}
