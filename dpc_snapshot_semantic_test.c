// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
struct unicode_string {uint16_t length, maximum; uint32_t padding; uint16_t *buffer;};
__declspec(dllimport) void KeInitializeDpc(void *, void *, void *);
__declspec(dllimport) uint8_t KeInsertQueueDpc(void *, void *, void *);
__declspec(dllimport) uint8_t KeRemoveQueueDpc(void *);
__declspec(dllimport) void *KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) int32_t KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) void KeRaiseIrql(uint8_t, uint8_t *);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumber(void);
static _Alignas(16) uint8_t dpc[0x40];
static _Alignas(16) uint8_t event[0x18];
static volatile uint32_t ready, queued, calls, wrong_cpu;
static void callback(void *object, void *context, void *a, void *b)
{
    if (KeGetCurrentProcessorNumber() != 0)
        wrong_cpu = 1;
    ++calls;
    KeSetEvent(event, 0, 0);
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
        KeInitializeEvent(event, 0, 0);
        KeInitializeDpc(dpc, (void *)callback, 0);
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
        while (!queued && ticks() < limit)
            __asm__ volatile("pause");
        KeLowerIrql(prior);
        if (!queued)
            return (int32_t)0xc0020502;
        int32_t status = KeWaitForSingleObject(event, 0, 0, 0, &timeout);
        if (status) {
            KeRemoveQueueDpc(dpc);
            return (int32_t)0xc0020503;
        }
        return calls == 1 && !wrong_cpu ? 0 : (int32_t)0xc0020504;
    }
    if (role == 'P') {
        uint64_t limit = ticks() + 12000000000ULL;
        while (!ready && ticks() < limit)
            __asm__ volatile("pause");
        if (!ready || !KeInsertQueueDpc(dpc, 0, 0))
            return (int32_t)0xc0020505;
        queued = 1;
        return 0;
    }
    return (int32_t)0xc0020506;
}
