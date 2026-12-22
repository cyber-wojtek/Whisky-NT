// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef int32_t NTSTATUS;
__declspec(dllimport) uint64_t KeQueryPerformanceCounter(uint64_t *);
__declspec(dllimport) uint64_t KeQueryInterruptTimePrecise(uint64_t *);
__declspec(dllimport) uint64_t KeQueryUnbiasedInterruptTimePrecise(uint64_t *);
__declspec(dllimport) uint64_t KeQueryUnbiasedInterruptTime(void);
__declspec(dllimport) void KeQuerySystemTimePrecise(uint64_t *);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
static void unload(void *driver) { (void)driver; }
static void (*volatile relocation_anchor)(void *) = unload;

NTSTATUS DriverEntry(void *driver, void *registry)
{
    uint64_t previous_time = 0, previous_qpc = 0, previous_unbiased = 0;
    _Alignas(8) uint8_t event[0x18];
    int64_t interval = -300000;
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020900;
    KeInitializeEvent(event, 0, 0);
    for (unsigned phase = 0; phase < 3; ++phase) {
        uint8_t previous_irql = KfRaiseIrql(phase == 1 ? 2 : 0);
        for (unsigned index = 0; index < 128; ++index) {
            uint64_t frequency, stamp, unbiased_stamp, system_time;
            uint64_t before = KeQueryPerformanceCounter(&frequency);
            uint64_t time = KeQueryInterruptTimePrecise(&stamp);
            uint64_t unbiased = KeQueryUnbiasedInterruptTimePrecise(&unbiased_stamp);
            uint64_t unbiased_shared = KeQueryUnbiasedInterruptTime();
            KeQuerySystemTimePrecise(&system_time);
            uint64_t after = KeQueryPerformanceCounter(0);
            if (!frequency || before > stamp || stamp > unbiased_stamp ||
                unbiased_stamp > after || time < previous_time ||
                stamp < previous_qpc || time < stamp / 100 ||
                unbiased != unbiased_stamp / 100 ||
                unbiased_shared > unbiased ||
                unbiased - unbiased_shared > UINT64_C(10000000) ||
                unbiased_shared < previous_unbiased ||
                system_time < UINT64_C(116444736000000000)) {
                KeLowerIrql(previous_irql);
                return (NTSTATUS)0xc0020901;
            }
            if (previous_qpc &&
                time - previous_time > (stamp - previous_qpc) / 100 + 1) {
                KeLowerIrql(previous_irql);
                return (NTSTATUS)0xc0020902;
            }
            previous_time = time;
            previous_qpc = stamp;
            previous_unbiased = unbiased_shared;
        }
        KeLowerIrql(previous_irql);
        if (phase != 1 && KeWaitForSingleObject(event, 0, 0, 0, &interval) != 0x102)
            return (NTSTATUS)0xc0020903;
    }
    return 0;
}
