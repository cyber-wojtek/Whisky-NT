// SPDX-License-Identifier: GPL-2.0
typedef unsigned long ULONG;
typedef unsigned char UCHAR;
__declspec(dllimport) void WheaLogInternalEvent(const void *record);
__declspec(dllimport) UCHAR KfRaiseIrql(UCHAR level);
__declspec(dllimport) void KeLowerIrql(UCHAR level);
__declspec(dllimport) void *WheaGetErrorSource(ULONG id);
__declspec(dllimport) long WheaConfigureErrorSource(ULONG index, const void *config);
__declspec(dllimport) long WheaUnconfigureErrorSource(ULONG index);

static long check_sources(void)
{
    static const struct { ULONG type, reserved; void *callback[5]; } config = { 4, 0, { 0 } };
    UCHAR old;
    int failed;

    if (WheaGetErrorSource(0) || WheaGetErrorSource(16) ||
        WheaGetErrorSource(17) || WheaGetErrorSource(~0UL))
        return (long)0xc0900001UL;
    if (WheaConfigureErrorSource(0, &config) != (long)0xc0000001UL)
        return (long)0xc0900002UL;
    failed = WheaGetErrorSource(0) != 0 || WheaGetErrorSource(4) != 0;
    if (WheaUnconfigureErrorSource(0) != (long)0xc0000001UL || failed ||
        WheaGetErrorSource(0))
        return (long)0xc0900003UL;
    old = KfRaiseIrql(2);
    failed = WheaGetErrorSource(1) != 0;
    KeLowerIrql(old);
    if (failed)
        return (long)0xc0900004UL;
#ifdef WHISKY_WHEA_LIVE_TEST
    /* Only the isolated source-table fixture publishes these IDs. */
    {
        ULONG *descriptor = WheaGetErrorSource(18);
        ULONG *other = WheaGetErrorSource(19);
        if (!descriptor || !other || descriptor == other ||
            descriptor[0] != 0x3cc || descriptor[1] != 11 ||
            descriptor[2] != 16 || descriptor[3] != 2 ||
            descriptor[7] != 18 || other[7] != 19 ||
            descriptor[0x3c8 / 4] != 0x567890ab)
            return (long)0xc0900005UL;
        descriptor[0x98 / 4] = 0x12345678;
        old = KfRaiseIrql(2);
        failed = WheaGetErrorSource(18) != descriptor ||
                 descriptor[0x98 / 4] != 0x12345678 || WheaGetErrorSource(20) ||
                 WheaGetErrorSource(21) || WheaGetErrorSource(22);
        KeLowerIrql(old);
        if (failed)
            return (long)0xc0900006UL;
        descriptor[3] = 4;
        if (WheaGetErrorSource(18) || WheaGetErrorSource(19) != other)
            return (long)0xc0900007UL;
        descriptor[3] = 3;
        if (WheaGetErrorSource(18) || descriptor[0x98 / 4] != 0x12345678)
            return (long)0xc0900008UL;
    }
#endif
    return 0;
}

static void unload(void *driver) { (void)driver; }
static void (*volatile callback)(void *) = unload;
long DriverEntry(void *driver, void *path)
{
    static const ULONG event[9] = {0x41454857, 1, 36, 1, 0, 0, 2, 4, 0x12345678};
    UCHAR old;
    long status = check_sources();
    (void)path;
    if (status)
        return status;
    WheaLogInternalEvent(event);
    old = KfRaiseIrql(2);
    WheaLogInternalEvent(event);
    KeLowerIrql(old);
    *(void (**)(void *))((UCHAR *)driver + 0x68) = callback;
    return 0;
}
