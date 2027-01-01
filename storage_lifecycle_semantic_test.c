// SPDX-License-Identifier: GPL-2.0
/* Negative and absent-owner checks for a clean Executive. */
#include <stdint.h>

struct record {
    uint32_t version, flags, bytes, reserved;
    uint64_t start, finish;
};
extern uint32_t IoRecordIoAttribution(uint64_t, const struct record *);
extern uint32_t IoSetIoAttributionIrp(void *, void *, uint32_t);
extern uint32_t IoGetIoAttributionHandle(void *, uint64_t *);
extern uint32_t FsRtlIsSystemPagingFile(const void *);
extern void *IoAllocateIrp(uint8_t, uint8_t);
extern void IoFreeIrp(void *);
extern void *PsGetCurrentProcess(void);
extern void *KeGetCurrentThread(void);

static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

uint32_t DriverEntry(void *driver, void *path)
{
    struct record record;
    uint64_t untouched = 0xabcdefff;
    void *irp;
    uint32_t result = 0;
    (void)path;

    *(void **)((uint8_t *)driver + 0x68) = (void *)anchor;
    record.version = 2;
    record.flags = 0x103;
    record.bytes = record.reserved = 0;
    record.start = record.finish = 0;
    if (IoRecordIoAttribution(0, &record) != 0xc0000059)
        return 0xc00e0001;
    record.version = 1;
    if (IoRecordIoAttribution(0, &record) != 0xc0000008)
        return 0xc00e0002;
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc00e0003;
    if (IoSetIoAttributionIrp(irp, KeGetCurrentThread(), 0) != 0xc000000d ||
        IoSetIoAttributionIrp(irp, PsGetCurrentProcess(), 3) != 0xc000000d ||
        IoSetIoAttributionIrp(irp, PsGetCurrentProcess(), 4) != 0xc000000d)
        result = 0xc00e0004;
    else if (IoSetIoAttributionIrp(irp, KeGetCurrentThread(), 1) != 0xc0000225 ||
             IoSetIoAttributionIrp(irp, PsGetCurrentProcess(), 2) != 0xc0000225 ||
             IoGetIoAttributionHandle(irp, &untouched) != 0xc0000225 ||
             untouched != 0xabcdefff)
        result = 0xc00e0005;
    else if (FsRtlIsSystemPagingFile(0) || FsRtlIsSystemPagingFile(irp))
        result = 0xc00e0006;
    IoFreeIrp(irp);
    return result;
}
