/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

__declspec(dllimport) void KeStallExecutionProcessor(uint32_t microseconds);
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t *frequency);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t level);
__declspec(dllimport) void KeLowerIrql(uint8_t level);
__declspec(dllimport) uint64_t KeIpiGenericCall(
    uint64_t (*callback)(uint64_t), uint64_t context);
__declspec(dllimport) uint32_t KeQueryActiveProcessorCountEx(uint16_t group);

static volatile uint32_t ipi_arrivals;
static volatile uint32_t ipi_failures;

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(void *) = unload;

static uint64_t flags(void)
{
    uint64_t result;

    __asm__ volatile("pushfq; popq %0" : "=r"(result) : : "memory");
    return result;
}

static uint64_t cr8(void)
{
    uint64_t result;

    __asm__ volatile("movq %%cr8, %0" : "=r"(result));
    return result;
}

static int measure(uint32_t microseconds)
{
    uint32_t units_100ns = (uint32_t)((uint64_t)microseconds * 10);
    uint64_t frequency;
    uint64_t before_flags = flags();
    uint64_t before_cr8 = cr8();
    uint8_t before_irql = KeGetCurrentIrql();
    uint64_t before = KeQueryPerformanceCounter(&frequency);
    uint64_t after;

    KeStallExecutionProcessor(microseconds);
    after = KeQueryPerformanceCounter(0);
    if ((flags() ^ before_flags) & ((1U << 9) | (1U << 10)))
        return 1;
    if (cr8() != before_cr8 || KeGetCurrentIrql() != before_irql)
        return 2;
    if (after < before || !frequency ||
        (after - before) * 10000000ULL < frequency * units_100ns)
        return 3;
    return 0;
}

static uint64_t ipi_callback(uint64_t cookie)
{
    if (measure(1) || measure(10) || measure(50))
        __atomic_fetch_add(&ipi_failures, 1, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&ipi_arrivals, 1, __ATOMIC_SEQ_CST);
    return cookie;
}

int32_t DriverEntry(void *driver, void *registry)
{
    static const uint8_t levels[] = {0, 1, 2, 5, 15};
    static const uint32_t intervals[] = {
        0, 1, 10, 50, 1000, 429496730U, 0x80000000U,
    };
    uint64_t previous_flags;
    uint64_t cookie = 0x15263748596a7b8cULL;
    uint32_t processors;
    int result;

    (void)registry;
    for (unsigned level = 0; level < sizeof(levels); ++level) {
        uint8_t previous = KfRaiseIrql(levels[level]);

        for (unsigned interval = 0;
             interval < sizeof(intervals) / sizeof(intervals[0]); ++interval) {
            result = measure(intervals[interval]);
            if (result) {
                KeLowerIrql(previous);
                return (int32_t)(0xe0010f00U + result);
            }
        }
        KeLowerIrql(previous);
    }
    previous_flags = flags();
    __asm__ volatile("cli" : : : "memory");
    result = measure(50);
    if (previous_flags & (1U << 9))
        __asm__ volatile("sti" : : : "memory");
    if (result)
        return (int32_t)(0xe0010f10U + result);
    processors = KeQueryActiveProcessorCountEx(0xffff);
    if (KeIpiGenericCall(ipi_callback, cookie) != cookie ||
        ipi_failures || ipi_arrivals != processors)
        return (int32_t)0xe0010f20U;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload_pointer;
    return 0;
}
