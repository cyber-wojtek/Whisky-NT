// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t u32;
typedef unsigned char u8;
struct config { u32 type, reserved; void *fn[5]; };
__declspec(dllimport) u32 WheaConfigureErrorSource(u32, const struct config *);
__declspec(dllimport) u32 WheaUnconfigureErrorSource(u32);
__declspec(dllimport) u32 WheaReportHwError(const void *);
__declspec(dllimport) u32 *WheaGetErrorSource(u32);
__declspec(dllimport) u32 DbgPrintEx(u32, u32, const char *, ...);
__declspec(dllimport) u32 KeDelayExecutionThread(u8, u8, const int64_t *);
__declspec(dllimport) u8 KfRaiseIrql(u8);
__declspec(dllimport) void KeLowerIrql(u8);

__declspec(dllimport) u8 KeGetCurrentIrql(void);
static unsigned int built;
#ifdef WHISKY_WHEA_HIGH_TEST
static u32 high_submit(u32 *packet, u8 level)
{
    u8 old = KfRaiseIrql(level);
    u32 status = WheaReportHwError(packet);
    u8 observed = KeGetCurrentIrql();

    KeLowerIrql(old);
    if (observed != level || KeGetCurrentIrql() != old)
        return 0xc0903200;
    return status;
}
#endif
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static u32 correct(u32 *descriptor, u32 *length)
{
    if (descriptor[2] != 3 || descriptor[7] != 2)
        return 0xc0903001;
    *length = 32;
    return 0;
}

static u32 build(u32 *descriptor, const u32 *packet, u32 *record,
                 u32 capacity, void *context)
{
    if (context || descriptor != WheaGetErrorSource(2) ||
        capacity != 232 || record[0] != 0x52455043 ||
        record[32] != 200 || record[33] != 32 ||
        packet[6] != 2 || packet[5] != 2)
        return 0xc0903002;
#ifdef WHISKY_WHEA_HIGH_TEST
    if ((packet[20] == 1 || packet[20] == 0x85) && KeGetCurrentIrql() <= 2)
        return 0xc0903201;
    if (packet[20] == 0x85) {
        record[32] = capacity;
        return 0;
    }
#endif
    ++built;
    if (packet[20] == 0x81)
        return 0xc0000001;
    if (packet[20] == 0x82)
        record[5] = capacity + 1;
    if (packet[20] == 0x83)
        record[32] = capacity;
    if (packet[20] == 0x84)
        return WheaUnconfigureErrorSource(3);
    record[3] = 2;
    record[50] = packet[20];
    return 0;
}

long DriverEntry(void *driver, void *path)
{
    static const struct config custom = {3, 0, {correct, 0, build, 0, 0}};
    static const int64_t delay = -20000000;
    u32 packet[21] = {0};
    u32 status;
    u8 old;

    (void)path;
    *(void (**)(void *))((u8 *)driver + 0x68) = anchor;
    packet[0] = 0x41454857;
    packet[1] = 3;
    packet[2] = sizeof(packet);
    packet[5] = 2;
    packet[6] = 2;
    packet[7] = 3;
    packet[16] = 80;
    packet[17] = 4;
    if (WheaReportHwError(packet) != 0xc00000c0)
        return 0xc0903010;
    if (WheaConfigureErrorSource(3, &custom) || !WheaGetErrorSource(2))
        return 0xc0903011;
    packet[5] = 0xc0000002;
    if (WheaReportHwError(packet) != 0xc000000d)
        return 0xc0903012;
    packet[5] = 3;
    if (WheaReportHwError(packet) || built)
        return 0xc0903013;
    packet[5] = 2;
    packet[20] = 0x81;
    if (WheaReportHwError(packet) != 0xc0000001)
        return 0xc0903014;
    packet[20] = 0x82;
    if (WheaReportHwError(packet) != 0xc000000d)
        return 0xc0903015;
    packet[20] = 0x83;
    if (WheaReportHwError(packet) != 0xc000000d)
        return 0xc0903016;
    packet[20] = 0x84;
    if (WheaReportHwError(packet) != 0xc0000184)
        return 0xc0903017;
#ifdef WHISKY_WHEA_HIGH_TEST
    packet[5] = 1;
    if (high_submit(packet, 3) != 0xc00000bb)
        return 0xc0903202;
    packet[5] = 2;
    packet[20] = 0x85;
    if (high_submit(packet, 3) != 0xc000000d)
        return 0xc0903203;
    packet[20] = 1;
    if (high_submit(packet, 5))
        return 0xc0903204;
#ifndef WHISKY_WHEA_READY_TEST
    packet[20] = 0x86;
    if (high_submit(packet, 5) != 0xc000009a || built != 5)
        return 0xc0903205;
    DbgPrintEx(0, 0, "W090 high slot busy and failed builder recycled\n");
#else
    for (u32 i = 2; i <= 4; i++) {
        static const int64_t pause = -100000;
        unsigned int attempt;
        packet[20] = i;
        for (attempt = 0; attempt < 200; ++attempt) {
            KeDelayExecutionThread(0, 0, &pause);
            status = high_submit(packet, 3);
            if (status != 0xc000009a)
                break;
        }
        if (status)
            return 0xc0903206;
    }
    KeDelayExecutionThread(0, 0, &delay);
    return built == 8 ? 0 : 0xc0903207;
#endif
#endif
#ifndef WHISKY_WHEA_READY_TEST
#ifdef WHISKY_WHEA_HIGH_TEST
    for (u32 i = 2; i <= 32; i++) {
#else
    for (u32 i = 1; i <= 32; i++) {
#endif
        packet[20] = i;
        old = KfRaiseIrql(2);
        status = WheaReportHwError(packet);
        KeLowerIrql(old);
        if (status)
            return 0xc0903100 + i;
    }
    packet[20] = 0xdeadbeef;
    if (WheaReportHwError(packet) != 0xc000009a || built != 36)
        return 0xc0903018;
    DbgPrintEx(0, 0, "W090 queued=32 rejected=6 reentry=1 owned=1\n");
    KeDelayExecutionThread(0, 0, &delay);
    /* Deliberately leave the provider active for driver-stop rundown. */
    return 0;
#endif
}
