// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
struct unicode_string {uint16_t length, maximum; uint32_t padding; uint16_t *buffer;};
__declspec(dllimport) void KeInitializeDpc(void *, void *, void *);
struct processor_number {uint16_t group; uint8_t number, reserved;};
__declspec(dllimport) void KeSetTargetProcessorDpc(void *, int8_t);
__declspec(dllimport) int32_t KeSetTargetProcessorDpcEx(
    void *, const struct processor_number *);
__declspec(dllimport) uint8_t KeInsertQueueDpc(void *, void *, void *);
__declspec(dllimport) uint8_t KeRemoveQueueDpc(void *);
__declspec(dllimport) void KeFlushQueuedDpcs(void);
__declspec(dllimport) void *KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) int32_t KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) void KeRaiseIrql(uint8_t, uint8_t *);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumber(void);
static _Alignas(16) uint8_t dpc[0x40];
static _Alignas(16) uint8_t event[0x18];
static _Alignas(16) uint8_t default_dpc[0x40];
static _Alignas(16) uint8_t default_event[0x18];
static _Alignas(16) uint8_t removed_dpc[0x40];
static volatile uint32_t ready, queued, calls, wrong_cpu;
static volatile uint32_t default_cpu;
static volatile uint32_t flush_started, flush_returned;
static volatile uint32_t removed_calls;
static void callback(void *object, void *context, void *a, void *b)
{
    if (KeGetCurrentProcessorNumber() != 0 || object != dpc ||
        a != (void *)1 || b != (void *)2)
        wrong_cpu = 1;
    ++calls;
    KeSetEvent(event, 0, 0);
}
static void default_callback(void *object, void *context, void *a, void *b)
{
    default_cpu = KeGetCurrentProcessorNumber();
    KeSetEvent(default_event, 0, 0);
}
static void removed_callback(void *object, void *context, void *a, void *b)
{
    ++removed_calls;
}
static void unload(void *driver) {(void)driver;}
static void (*volatile relocation_anchor)(void *) = unload;
static uint64_t ticks(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
int32_t DriverEntry(void *driver, struct unicode_string *path)
{
    if (!path || path->length != 2 || relocation_anchor != unload)
        return (int32_t)0xc0020500;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    uint16_t role = path->buffer[0];
    if (role == 'S') {
        const struct processor_number cpu0 = {0, 0, 0};
        const struct processor_number invalid = {0, 0, 1};

        KeInitializeEvent(event, 0, 0);
        KeInitializeEvent(default_event, 0, 0);
        KeInitializeDpc(dpc, (void *)callback, 0);
        KeInitializeDpc(default_dpc, (void *)default_callback, 0);
        KeInitializeDpc(removed_dpc, (void *)removed_callback, 0);
        KeSetTargetProcessorDpc(removed_dpc, 0);
        default_cpu = UINT32_MAX;
        if (KeSetTargetProcessorDpcEx(dpc, &invalid) != (int32_t)0xc000000d ||
            *(uint16_t *)(dpc + 2) != 0)
            return (int32_t)0xc0020507;
        if (KeSetTargetProcessorDpcEx(dpc, &cpu0) ||
            *(uint16_t *)(dpc + 2) != 0x500)
            return (int32_t)0xc0020508;
        KeSetTargetProcessorDpc(dpc, 1);
        KeSetTargetProcessorDpc(dpc, -1);
        if (*(uint16_t *)(dpc + 2) != 0x501)
            return (int32_t)0xc0020509;
        KeSetTargetProcessorDpc(dpc, 0);
        if (*(uint16_t *)(dpc + 2) != 0x500)
            return (int32_t)0xc002050a;
        return 0;
    }
    if (role == 'H') {
        const int64_t timeout = -30000000;
        uint8_t prior;
        if (KeGetCurrentProcessorNumber() != 0)
            return (int32_t)0xc0020501;
        KeRaiseIrql(2, &prior);
        uint64_t limit = ticks() + 12000000000ULL;
        ready = 1;
        while (!flush_started && ticks() < limit)
            __asm__ volatile("pause");
        uint64_t hold_until = ticks() + 10000000ULL;
        while (!flush_returned && ticks() < hold_until)
            __asm__ volatile("pause");
        uint32_t returned_at_dispatch = flush_returned;
        KeLowerIrql(prior);
        if (!queued || !flush_started)
            return (int32_t)0xc0020502;
        if (returned_at_dispatch)
            return (int32_t)0xc002050d;
        int32_t status = KeWaitForSingleObject(event, 0, 0, 0, &timeout);
        if (status) {
            KeRemoveQueueDpc(dpc);
            return (int32_t)0xc0020503;
        }
        return calls == 1 && !wrong_cpu ? 0 : (int32_t)0xc0020504;
    }
    if (role == 'P') {
        static const struct processor_number cpu1 = {0, 1, 0};
        const int64_t timeout = -30000000;
        uint64_t limit = ticks() + 12000000000ULL;
        int32_t status = 0;

        while (!ready && ticks() < limit)
            __asm__ volatile("pause");
        if (!ready || !KeInsertQueueDpc(dpc, (void *)1, (void *)2))
            return (int32_t)0xc0020505;
        KeSetTargetProcessorDpc(dpc, 1);
        if (KeSetTargetProcessorDpcEx(dpc, &cpu1) ||
            *(uint16_t *)(dpc + 2) != 0x500 ||
            *(void **)(dpc + 0x28) != (void *)1 ||
            *(void **)(dpc + 0x30) != (void *)2)
            status = (int32_t)0xc002050b;
        if (!KeInsertQueueDpc(removed_dpc, 0, 0) ||
            !KeRemoveQueueDpc(removed_dpc) || KeRemoveQueueDpc(removed_dpc))
            status = (int32_t)0xc002050f;
        queued = 1;
        flush_started = 1;
        KeFlushQueuedDpcs();
        flush_returned = 1;
        if (status)
            return status;
        if (calls != 1 || wrong_cpu || removed_calls ||
            *(void **)(dpc + 0x38) || *(void **)(removed_dpc + 0x38))
            return (int32_t)0xc002050e;
        if (!KeInsertQueueDpc(default_dpc, 0, 0) ||
            KeWaitForSingleObject(default_event, 0, 0, 0, &timeout) ||
            default_cpu != 1 || *(uint16_t *)(default_dpc + 2) != 1)
            return (int32_t)0xc002050c;
        KeFlushQueuedDpcs();
        return 0;
    }
    return (int32_t)0xc0020506;
}
