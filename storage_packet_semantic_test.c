// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef void (*callback)(void *,void *);
extern uint8_t *IoAllocateIrp(uint8_t,uint8_t);
extern void IoFreeIrp(void *);
extern uint32_t IoCreateDevice(void *,uint32_t,void *,uint32_t,uint32_t,uint8_t,void **);
extern void IoDeleteDevice(void *);
extern void IoStartPacket(void *,void *,const uint32_t *,callback);
extern void IoStartNextPacket(void *,uint8_t);
extern void IoSetStartIoAttributes(void *,uint8_t,uint8_t);
extern uint8_t KeRemoveEntryDeviceQueue(void *,void *);
extern void IoReleaseCancelSpinLock(uint8_t);
extern uint8_t KeGetCurrentIrql(void);
extern uint8_t KeRaiseIrqlToDpcLevel(void);
extern void KeLowerIrql(uint8_t);

static uint8_t *packets[8];
static void *sequence[16], *owner;
static unsigned count, depth, peak, canceled, advance, errors;

static void start(void *device, void *irp)
{
    uint8_t *p = irp;
    if (KeGetCurrentIrql()!=2 || device!=owner ||
        *(void **)((uint8_t *)device+0x20)!=irp || p[0x8c] ||
        *(void **)(p+0x68) || count>=16) {
        ++errors;
        return;
    }
    sequence[count++] = irp;
    if (++depth > peak)
        peak = depth;
    if (advance)
        IoStartNextPacket(device,1);
    --depth;
}

static void cancel(void *device, void *irp)
{
    uint8_t *p = irp;
    if (device!=owner || !p[0x44] || p[0x45]!=2 ||
        KeGetCurrentIrql()!=2 || *(void **)(p+0x68) ||
        !KeRemoveEntryDeviceQueue((uint8_t *)device+0xa0,p+0x78) ||
        KeRemoveEntryDeviceQueue((uint8_t *)device+0xa0,p+0x78))
        ++errors;
    ++canceled;
    IoReleaseCancelSpinLock(p[0x45]);
}

static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;
uint32_t DriverEntry(void *driver,void *path)
{
    static const uint32_t keys[] = {0,30,10,10,20,0,40,0};
    static const unsigned order[] = {0,2,3,4,1,6,7};
    callback *slot = (callback *)((uint8_t *)driver+0x60);
    callback saved = *slot;
    uint8_t old;
    uint32_t result = 0;
    unsigned allocated = 0;
    (void)path;
    *(void **)((uint8_t *)driver+0x68) = (void *)anchor;
    if (IoCreateDevice(driver,0,0,0x22,0,0,&owner))
        return 0xc00b0001;
    *slot = start;
    for (; allocated<8; ++allocated) {
        packets[allocated] = IoAllocateIrp(1,0);
        if (!packets[allocated]) {
            result = 0xc00b0002;
            goto done;
        }
    }
    count = depth = peak = canceled = advance = errors = 0;
    IoSetStartIoAttributes(owner,1,1);
    packets[5][0x44] = 1;
    for (unsigned i=0; i<8; ++i)
        IoStartPacket(owner,packets[i],i==7 ? 0 : &keys[i],cancel);
    if (count!=1 || canceled!=1 || packets[5][0x8c] || !packets[1][0x8c] ||
        *(uint32_t *)(packets[1]+0x88)!=30 || KeGetCurrentIrql()!=0)
        result = 0xc00b0003;
    advance = 1;
    old = KeRaiseIrqlToDpcLevel();
    IoStartNextPacket(owner,1);
    KeLowerIrql(old);
    if (errors || count!=7 || peak!=1 || depth ||
        *(void **)((uint8_t *)owner+0x20) || *((uint8_t *)owner+0xc0))
        result = 0xc00b0004;
    for (unsigned i=0; i<7; ++i)
        if (sequence[i]!=packets[order[i]])
            result = 0xc00b0005;
    if (!result) {
        advance = 0;
        IoStartPacket(owner,packets[0],0,0);
        old = KeRaiseIrqlToDpcLevel();
        IoStartNextPacket(owner,0);
        KeLowerIrql(old);
        if (errors || count!=8 || sequence[7]!=packets[0] ||
            KeGetCurrentIrql()!=0 || *((uint8_t *)owner+0xc0))
            result = 0xc00b0006;
    }
done:
    *slot = saved;
    while (allocated)
        IoFreeIrp(packets[--allocated]);
    IoDeleteDevice(owner);
    return result;
}
