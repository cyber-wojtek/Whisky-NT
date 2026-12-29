typedef unsigned long ULONG;
typedef unsigned long long SIZE_T;
typedef unsigned long long HANDLE;
typedef long NTSTATUS;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xc0000008)

typedef struct _ALPC_DATA_VIEW_ATTR_TEST {
    ULONG Flags;
    ULONG Padding;
    HANDLE SectionHandle;
    void *ViewBase;
    SIZE_T ViewSize;
} ALPC_DATA_VIEW_ATTR_TEST;

typedef struct _DRIVER_OBJECT_PREFIX {
    unsigned char prefix[0x68];
    void (*unload)(void *);
} DRIVER_OBJECT_PREFIX;

extern NTSTATUS ZwAlpcCreatePort(HANDLE *, void *, void *);
extern NTSTATUS ZwAlpcCreatePortSection(HANDLE, ULONG, HANDLE, SIZE_T,
                                        HANDLE *, SIZE_T *);
extern NTSTATUS ZwAlpcCreateSectionView(HANDLE, ULONG,
                                        ALPC_DATA_VIEW_ATTR_TEST *);
extern NTSTATUS ZwAlpcDeleteSectionView(HANDLE, ULONG, void *);
extern NTSTATUS ZwAlpcDeletePortSection(HANDLE, ULONG, HANDLE);
extern NTSTATUS ZwClose(HANDLE);
extern void *IoAllocateMdl(void *, ULONG, unsigned char, unsigned char, void *);
extern void IoFreeMdl(void *);
extern void MmProbeAndLockPages(void *, unsigned char, ULONG);
extern void MmUnlockPages(void *);
extern void *MmGetSystemAddressForMdlSafe(void *, ULONG);

static void alpc_test_unload(void *driver)
{
    (void)driver;
}

static void (*volatile alpc_test_unload_pointer)(void *) = alpc_test_unload;

#define NO_SPACE ((NTSTATUS)0xc000009a)
#define BAD_ADDRESS ((NTSTATUS)0xc0000141)
#define QUOTA ((NTSTATUS)0xc0000044)
#define FAULT ((NTSTATUS)0xc0000005)
#define REGION 65536ULL

static NTSTATUS sections(HANDLE port)
{
    HANDLE section = 0, replacement = 0;
    SIZE_T actual = 0;
    ALPC_DATA_VIEW_ATTR_TEST a, b, c;
    void *mdls[3];
    volatile unsigned char *maps[3];
    ULONG locked = 0;
    NTSTATUS error = 0;

    a.Flags = a.Padding = b.Flags = b.Padding = c.Flags = c.Padding = 0;
    a.ViewBase = b.ViewBase = c.ViewBase = 0;
    mdls[0] = mdls[1] = mdls[2] = 0;
    if (ZwAlpcCreatePortSection(port, 0, 0, REGION + 5000, &section, &actual) ||
        actual != 2 * REGION || section != 0x10)
        return (NTSTATUS)0xc0030020;
    a.SectionHandle = b.SectionHandle = c.SectionHandle = section;
    a.ViewSize = 4096;
    b.ViewSize = 4095;
    c.ViewSize = 1;
    a.Padding = 0x77777777;
    if (ZwAlpcCreateSectionView(port, 0, &a) || !a.ViewBase ||
        a.ViewSize != 4096 || a.Padding != 0x77777777 || a.SectionHandle != section)
        return (NTSTATUS)0xc0030003;
    if (ZwAlpcCreateSectionView(port, 0, &b) || !b.ViewBase ||
        b.ViewBase == a.ViewBase || b.ViewSize != 4096)
        return (NTSTATUS)0xc003000a;
    if (ZwAlpcCreateSectionView(port, 0, &c) != NO_SPACE ||
        c.ViewBase || c.ViewSize != 1)
        return (NTSTATUS)0xc0030021;
    for (ULONG i = 0; i < 3; ++i) {
        mdls[i] = IoAllocateMdl(i == 2 ? b.ViewBase : a.ViewBase, 4096, 0, 0, 0);
        if (!mdls[i]) {
            error = (NTSTATUS)0xc003000c;
            goto release;
        }
        MmProbeAndLockPages(mdls[i], 1, 1);
        ++locked;
        maps[i] = MmGetSystemAddressForMdlSafe(mdls[i], 0x40000020);
        if (!maps[i] || maps[i] != MmGetSystemAddressForMdlSafe(mdls[i], 0x40000020)) {
            error = (NTSTATUS)0xc003000d;
            goto release;
        }
    }
    if (maps[0] == maps[1] || maps[1] == maps[2] || maps[0] == maps[2]) {
        error = (NTSTATUS)0xc003000f;
        goto release;
    }
    maps[0][37] = 0xa6;
    maps[1][4095] = 0x79;
    if (maps[1][37] != 0xa6 || maps[0][4095] != 0x79 ||
        maps[2][37] || maps[2][4095]) {
        error = (NTSTATUS)0xc003000e;
        goto release;
    }
    maps[2][37] = 0x11;
    if (maps[0][37] != 0xa6 || ZwAlpcDeleteSectionView(port, 0, a.ViewBase) ||
        ZwAlpcCreateSectionView(port, 0, &c) || c.ViewSize != 4096) {
        error = (NTSTATUS)0xc0030022;
        goto release;
    }
    if (ZwAlpcDeletePortSection(port, 0, section) ||
        ZwAlpcDeletePortSection(port, 0, section) != STATUS_INVALID_HANDLE) {
        error = (NTSTATUS)0xc0030004;
        goto release;
    }
    a.ViewBase = 0;
    if (ZwAlpcCreateSectionView(port, 0, &a) != STATUS_INVALID_HANDLE ||
        ZwAlpcCreatePortSection(port, 0, 0, 1, &replacement, &actual) ||
        replacement != section || actual != REGION ||
        ZwAlpcDeletePortSection(port, 0, replacement) || maps[2][37] != 0x11) {
        error = (NTSTATUS)0xc0030023;
        goto release;
    }
    {
        void *again = IoAllocateMdl(c.ViewBase, 4096, 0, 0, 0);
        volatile unsigned char *alias;
        if (!again) {
            error = (NTSTATUS)0xc0030024;
            goto release;
        }
        MmProbeAndLockPages(again, 1, 1);
        alias = MmGetSystemAddressForMdlSafe(again, 0x40000020);
        if (!alias || alias[37] != 0xa6 || alias[4095] != 0x79)
            error = (NTSTATUS)0xc0030025;
        MmUnlockPages(again);
        IoFreeMdl(again);
    }
release:
    while (locked)
        MmUnlockPages(mdls[--locked]);
    for (ULONG i = 0; i < 3; ++i)
        if (mdls[i])
            IoFreeMdl(mdls[i]);
    if (error)
        return error;
    if (ZwAlpcDeleteSectionView(port, 0, b.ViewBase) ||
        ZwAlpcDeleteSectionView(port, 0, c.ViewBase) ||
        ZwAlpcDeleteSectionView(port, 0, c.ViewBase) != BAD_ADDRESS)
        return (NTSTATUS)0xc0030006;
    if (ZwAlpcCreatePortSection(port, 0, 0, 0, &section, &actual) != STATUS_INVALID_PARAMETER ||
        ZwAlpcCreatePortSection(port, 1, 0, 1, &section, &actual) != STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0030009;
    section = 0;
    if (ZwAlpcCreatePortSection(port, 0, 0, 4096, &section, (SIZE_T *)1) != FAULT ||
        !section || ZwAlpcDeletePortSection(port, 0, section) != STATUS_INVALID_HANDLE)
        return (NTSTATUS)0xc0030010;
    if (ZwAlpcCreatePortSection(port, 0, 0, 4096, &section, &actual) ||
        section != 0x10 || actual != REGION)
        return (NTSTATUS)0xc0030011;
    a.SectionHandle = section;
    a.ViewSize = REGION + 1;
    if (ZwAlpcCreateSectionView(port, 0, &a) != NO_SPACE || a.ViewBase)
        return (NTSTATUS)0xc0030012;
    a.ViewSize = 4097;
    if (ZwAlpcCreateSectionView(port, 0, &a) != QUOTA || a.ViewBase || a.ViewSize != 4097)
        return (NTSTATUS)0xc0030026;
    a.ViewSize = 4096;
    if (ZwAlpcCreateSectionView(port, 0, &a) || !a.ViewBase)
        return (NTSTATUS)0xc0030013;
    /* Leave a section and view for the runner's live-mm leak check. */
    return 0;
}

extern NTSTATUS ZwAlpcCreateResourceReserve(HANDLE, ULONG, SIZE_T, ULONG *);
extern NTSTATUS ZwAlpcDeleteResourceReserve(HANDLE, ULONG, ULONG);
static NTSTATUS reserves(HANDLE port)
{
    struct { ULONG id, guard; } out = {0x12345678, 0xcafebabe};
    HANDLE section = 0;
    SIZE_T actual;
    ULONG other = 0;
    if (ZwAlpcCreateResourceReserve(port, 1, 256, &out.id) != STATUS_INVALID_PARAMETER ||
        ZwAlpcCreateResourceReserve(port, 0, 39, &out.id) != STATUS_INVALID_PARAMETER ||
        ZwAlpcCreateResourceReserve(port, 0, 0xffd8, &out.id) != (NTSTATUS)0x80000005 ||
        ZwAlpcCreateResourceReserve(0, 0, 256, &out.id) != STATUS_INVALID_HANDLE ||
        out.id != 0x12345678 || out.guard != 0xcafebabe)
        return (NTSTATUS)0xc0030030;
    if (ZwAlpcCreateResourceReserve(port, 0, 256, (ULONG *)1) != FAULT ||
        ZwAlpcCreateResourceReserve(port, 0, 256, &out.id) ||
        out.id != 0x80000010 || out.guard != 0xcafebabe)
        return (NTSTATUS)0xc0030031;
    if (ZwAlpcCreatePortSection(port, 0, 0, 1, &section, &actual) ||
        section != 0x11 || ZwAlpcDeletePortSection(port, 0, 0x10) != STATUS_INVALID_HANDLE ||
        ZwAlpcDeleteResourceReserve(port, 0, 0x80000011) != STATUS_INVALID_HANDLE ||
        ZwAlpcDeleteResourceReserve(port, 0, 0x10) != STATUS_INVALID_PARAMETER ||
        ZwAlpcDeleteResourceReserve(port, 1, out.id) != STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0030032;
    if (ZwAlpcCreateResourceReserve(port, 0, 0xffd7, &other) || other != 0x80000012 ||
        ZwAlpcDeleteResourceReserve(port, 0, out.id) ||
        ZwAlpcDeleteResourceReserve(port, 0, out.id) != STATUS_INVALID_HANDLE ||
        ZwAlpcCreateResourceReserve(port, 0, 40, &out.id) || out.id != 0x80000010 ||
        ZwAlpcDeleteResourceReserve(port, 0, out.id) ||
        ZwAlpcDeletePortSection(port, 0, section))
        return (NTSTATUS)0xc0030033;
    /* Keep the maximum-size reserve live until port close. */
    return 0;
}

NTSTATUS DriverEntry(DRIVER_OBJECT_PREFIX *driver, void *registry_path)
{
    static SIZE_T attributes[9] = {0, 0, 512, 0, 0, 0, 4096, 0, 0};
    HANDLE port = 0;
    NTSTATUS status;

    (void)registry_path;
    driver->unload = alpc_test_unload_pointer;
    if (ZwAlpcCreatePort(&port, 0, attributes) || !port)
        return (NTSTATUS)0xc0030001;
    status = sections(port);
    if (ZwClose(port) && !status)
        status = (NTSTATUS)0xc0030007;
    if (!status) {
        if (ZwAlpcCreatePort(&port, 0, 0))
            return (NTSTATUS)0xc0030034;
        status = reserves(port);
        if (ZwClose(port) && !status)
            status = (NTSTATUS)0xc0030035;
    }
    return status;
}
