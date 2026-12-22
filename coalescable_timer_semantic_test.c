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

    return 0;
}
