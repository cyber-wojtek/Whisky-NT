// SPDX-License-Identifier: GPL-2.0
typedef unsigned long u32;
typedef unsigned char u8;
struct configuration { u32 type, reserved; void *fn[5]; };
__declspec(dllimport) long WheaConfigureErrorSource(u32, const struct configuration *);
__declspec(dllimport) long WheaUnconfigureErrorSource(u32);
__declspec(dllimport) u32 *WheaGetErrorSource(u32);
__declspec(dllimport) long PshedSetErrorSourceInfo(void *);
__declspec(dllimport) u8 KfRaiseIrql(u8);
__declspec(dllimport) void KeLowerIrql(u8);
static volatile u32 corrected, started, stopped, reject, bad;
static u32 *borrowed;
static long correct(u32 *d, u32 *length)
{
    if (d[2] != 3 || d[3] != 1 || d[7] != 2 || *length)
        bad = 1;
    ++corrected;
    *length = 32;
    return 0;
}
static long initialize(u32 phase, u32 *d, void *context)
{
    if (phase != 1 || d[3] != 2 || context || WheaGetErrorSource(2))
        bad = 1;
    ++started;
    borrowed = d;
    return reject ? (long)0xc0000001 : 0;
}
static void stop(void *context)
{
    if (context || WheaGetErrorSource(2))
        bad = 1;
    ++stopped;
}
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;
long DriverEntry(void *driver, void *path)
{
    static const struct configuration defaults = { 0 };
    static const struct configuration custom = { 3, 0, { correct, initialize, 0, 0, stop } };
    static u32 absent[0x3cc/4];
    static const u32 types[4] = { 0, 1, 3, 7 };
    u32 *d;
    u8 old;
    (void)path;
    *(void (**)(void *))((u8 *)driver + 0x68) = anchor;
    absent[7] = 99;
    if (PshedSetErrorSourceInfo(absent) != (long)0xc0000225)
        return (long)0xc0901001;
    for (u32 i = 0; i < 4; ++i)
        if (WheaGetErrorSource(i))
            return (long)0xc0901002;
    reject = 1;
    if (WheaConfigureErrorSource(3, &custom) || !borrowed || borrowed[3] != 1 ||
        WheaGetErrorSource(2) || started != 1 || corrected != 1 || bad)
        return (long)0xc0901003;
    if (WheaUnconfigureErrorSource(3) != (long)0xc0000001 || stopped)
        return (long)0xc0901004;
    reject = 0;
    if (WheaConfigureErrorSource(3, &custom) || started != 2 ||
        corrected != 2 || bad || WheaGetErrorSource(2) != borrowed)
        return (long)0xc0901005;
    if (WheaUnconfigureErrorSource(3) != (long)0xc0000001 ||
        stopped != 1 || bad || WheaGetErrorSource(2))
        return (long)0xc0901006;
    for (u32 i = 0; i < 4; ++i) {
        if (WheaConfigureErrorSource(types[i], &defaults))
            return (long)0xc0901010 + i;
        old = KfRaiseIrql(2);
        d = WheaGetErrorSource(i);
        KeLowerIrql(old);
        if (!d || d[0] != 0x3cc || d[1] != 10 || d[2] != types[i] ||
            d[3] != 2 || d[7] != i || !d[5] || !d[6])
            return (long)0xc0901020 + i;
        if (PshedSetErrorSourceInfo(d) != (long)0xc00000bb)
            return (long)0xc0901030 + i;
    }
    for (u32 i = 0; i < 4; ++i)
        if (WheaUnconfigureErrorSource(types[i]) != (long)0xc0000001 ||
            WheaGetErrorSource(i))
            return (long)0xc0901040 + i;
    return started == 2 && corrected == 2 && stopped == 1 && !bad ? 0 : (long)0xc0901050;
}
