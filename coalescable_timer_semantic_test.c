// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef int32_t NTSTATUS;

__declspec(dllimport) void KeInitializeTimer(void *timer);
__declspec(dllimport) uint8_t KeSetCoalescableTimer(
    void *timer, int64_t due_time, uint32_t period_ms,
    uint32_t tolerable_delay_ms, void *dpc);
__declspec(dllimport) uint8_t KeCancelTimer(void *timer);
__declspec(dllimport) int32_t KeReadStateTimer(void *timer);
__declspec(dllimport) uint64_t KeQueryInterruptTimePrecise(uint64_t *qpc);
__declspec(dllimport) uint32_t KeQueryTimeIncrement(void);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *object, uint32_t reason, uint8_t mode, uint8_t alertable,
    const int64_t *timeout);

/* The image stays mapped across a stop and second DriverEntry. Once the
 * timer is cancelled or a one-shot completes, its storage belongs to the
 * caller. Reuse it before returning, then check it after image cleanup. */
static _Alignas(8) volatile uint8_t cancelled[0x40], expired[0x40];
static volatile uint32_t reuse_generation;

__declspec(dllimport) uint32_t PsCreateSystemThread(
    uintptr_t *, uint32_t, void *, uintptr_t, void *, void (*)(void *), void *);
__declspec(dllimport) void PsTerminateSystemThread(uint32_t);
__declspec(dllimport) uint32_t ZwWaitForSingleObject(uintptr_t, uint8_t, const int64_t *);
__declspec(dllimport) uint32_t ZwClose(uintptr_t);

static _Alignas(8) uint8_t shared_timer[0x40];
static uint32_t ready, begin, worker_error;

static void reset_worker(void *argument)
{
    uint8_t *timer = argument;

    __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&begin, __ATOMIC_ACQUIRE))
        __asm__ volatile("pause");
    for (unsigned i = 0; i < 256; ++i) {
        KeSetCoalescableTimer(timer, -600000000, 0, 0, 0);
        KeCancelTimer(timer);
        if (KeReadStateTimer(timer))
            __atomic_store_n(&worker_error, 1, __ATOMIC_RELEASE);
    }
    PsTerminateSystemThread(0);
}

static NTSTATUS check_reset(void)
{
    uintptr_t thread = 0;
    int64_t bound = -30000000;
    uint32_t status;

    ready = begin = worker_error = 0;
    KeInitializeTimer(shared_timer);
    if (PsCreateSystemThread(&thread, 0x100000, 0, 0, 0, reset_worker, shared_timer))
        return (NTSTATUS)0xc0020a70;
    /* Wait with a bounded NT delay so the worker can run on one CPU. */
    for (unsigned i = 0; i < 1000 && !__atomic_load_n(&ready, __ATOMIC_ACQUIRE); ++i) {
        int64_t delay = -10000;

        KeWaitForSingleObject(shared_timer, 0, 0, 0, &delay);
    }
    status = __atomic_load_n(&ready, __ATOMIC_ACQUIRE) ? 0 : 0xc0020a71U;
    __atomic_store_n(&begin, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < 256; ++i) {
        KeSetCoalescableTimer(shared_timer, -600000000, 10, 1, 0);
        KeCancelTimer(shared_timer);
    }
    if (ZwWaitForSingleObject(thread, 0, &bound)) {
        status = 0xc0020a72U;
        ZwWaitForSingleObject(thread, 0, 0);
    }
    if (ZwClose(thread))
        status = 0xc0020a73U;
    if (status)
        return (NTSTATUS)status;
    if (__atomic_load_n(&worker_error, __ATOMIC_ACQUIRE) ||
        KeReadStateTimer(shared_timer) || KeCancelTimer(shared_timer))
        return (NTSTATUS)0xc0020a74;
    for (unsigned i = 0; i < 32; ++i) {
        KeInitializeTimer(shared_timer);
        if (KeSetCoalescableTimer(shared_timer, -600000000, 0, 0, 0) ||
            !KeSetCoalescableTimer(shared_timer, -500000000, 0, 0, 0) ||
            !KeCancelTimer(shared_timer) || KeCancelTimer(shared_timer))
            return (NTSTATUS)0xc0020a75;
    }
    return 0;
}

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = unload;

NTSTATUS DriverEntry(void *driver, void *registry)
{
    _Alignas(8) uint8_t timer[0x40] = {0};
    uint64_t qpc;
    int64_t immediate = 0;
    int64_t wait_timeout = -20000000;
    const int64_t due = 5000000;
    const uint32_t tolerance_ms = 500;
    const uint32_t time_increment = KeQueryTimeIncrement();
    uint64_t shared_start_time;
    uint64_t due_time;
    uint64_t fired_time;
    uint64_t earliest_time;
    uint64_t latest_time;
    NTSTATUS wait_status;
    (void)registry;

    if (relocation_anchor != unload || !time_increment)
        return (NTSTATUS)0xc0020a00;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (reuse_generation) {
        unsigned int damage = 0;

        for (unsigned int i = 0; i < sizeof(cancelled); ++i) {
            if (cancelled[i] != 0xa5)
                damage |= 1;
            if (expired[i] != 0xdb)
                damage |= 2;
        }
        if (damage)
            return (NTSTATUS)(0xc0020a60U | damage);
    }
    KeInitializeTimer(timer);
    if (*(uint8_t *)timer != 8 || KeReadStateTimer(timer) != 0)
        return (NTSTATUS)0xc0020a01;

    shared_start_time = *(volatile uint64_t *)(uintptr_t)
        UINT64_C(0xfffff78000000008);
    if (KeSetCoalescableTimer(timer, -due, 0, tolerance_ms, 0))
        return (NTSTATUS)0xc0020a02;
    due_time = *(uint64_t *)(timer + 0x18);
    if (!due_time)
        return (NTSTATUS)0xc0020a31;
    if (due_time < shared_start_time + (uint64_t)due)
        return (NTSTATUS)0xc0020a32;
    if (due_time > shared_start_time + (uint64_t)due +
                   (uint64_t)tolerance_ms * 10000)
        return (NTSTATUS)0xc0020a33;
    if (*(uint16_t *)(timer + 0x3a) != 1)
        return (NTSTATUS)0xc0020a34;
    if (*(uint32_t *)(timer + 0x3c) != 0)
        return (NTSTATUS)0xc0020a35;
    if (!(*(uint8_t *)timer & 0x80))
        return (NTSTATUS)0xc0020a36;
    if (KeReadStateTimer(timer) != 0)
        return (NTSTATUS)0xc0020a37;

    if (KeWaitForSingleObject(timer, 0, 0, 0, &immediate) != 0x102)
        return (NTSTATUS)0xc0020a04;
    wait_status = KeWaitForSingleObject(timer, 0, 0, 0, &wait_timeout);
    fired_time = KeQueryInterruptTimePrecise(&qpc);
    earliest_time = due_time - time_increment;
    latest_time = due_time +
                  (uint64_t)tolerance_ms * 10000 +
                  (uint64_t)time_increment * 64;
    if (wait_status != 0 || fired_time < earliest_time ||
        fired_time > latest_time || KeReadStateTimer(timer) != 1 ||
        KeCancelTimer(timer))
        return (NTSTATUS)0xc0020a05;

    if (KeSetCoalescableTimer(timer, -50000000, 0, 1000, 0) ||
        !KeCancelTimer(timer) || KeCancelTimer(timer) ||
        (*(uint8_t *)timer & 0x80))
        return (NTSTATUS)0xc0020a06;

    if (KeSetCoalescableTimer(timer, -1000000, 100, 250, 0))
        return (NTSTATUS)0xc0020a07;
    wait_status = KeWaitForSingleObject(timer, 0, 0, 0, &wait_timeout);
    if (wait_status != 0 || KeReadStateTimer(timer) != 1 ||
        !(*(uint8_t *)timer & 0x80) || !KeCancelTimer(timer) ||
        (*(uint8_t *)timer & 0x80))
        return (NTSTATUS)0xc0020a08;

    KeInitializeTimer((void *)cancelled);
    if (KeSetCoalescableTimer((void *)cancelled, -50000000, 10, 0, 0) ||
        !KeCancelTimer((void *)cancelled) || KeReadStateTimer((void *)cancelled))
        return (NTSTATUS)0xc0020a50;
    KeInitializeTimer((void *)expired);
    if (KeSetCoalescableTimer((void *)expired, -100000, 0, 0, 0) ||
        KeWaitForSingleObject((void *)expired, 0, 0, 0, &wait_timeout) ||
        KeReadStateTimer((void *)expired) != 1)
        return (NTSTATUS)0xc0020a51;
    for (unsigned int i = 0; i < sizeof(cancelled); ++i) {
        cancelled[i] = 0xa5;
        expired[i] = 0xdb;
    }
    ++reuse_generation;
    return check_reset();
}
