// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t status;
extern uint8_t *IoAllocateIrp(uint8_t, uint8_t);
extern void IoFreeIrp(void *);
extern status IoGetGenericIrpExtension(void *,void *,uint16_t);
extern status IoSetGenericIrpExtension(void *,const void *,uint16_t,uint8_t);
extern status IoGetPagingIoPriority(void *);
extern status IoSetActivityIdIrp(void *, const void *);
extern status IoPropagateActivityIdToThread(void *,void *,void **);
extern void *IoGetActivityIdThread(void);
extern void IoClearActivityIdThread(void *);
extern void IoSetHardErrorOrVerifyDevice(void *,void *);
extern void IoSetStartIoAttributes(void *,uint8_t,uint8_t);
extern status RtlWriteRegistryValue(uint32_t,const uint16_t *,const uint16_t *,uint32_t,const void *,uint32_t);
extern status RtlDeleteRegistryValue(uint32_t,const uint16_t *,const uint16_t *);
extern status IoCreateDevice(void *,uint32_t,void *,uint32_t,uint32_t,uint8_t,void **);
extern void IoDeleteDevice(void *);
extern void *KeGetCurrentThread(void);
struct string { uint16_t length,maximum; uint32_t pad; const uint16_t *buffer; };
struct attributes {
    uint32_t length,pad;
    uintptr_t root;
    const struct string *name;
    uint32_t flags,pad2;
    void *sd,*qos;
};
extern status ZwCreateKey(uintptr_t *,uint32_t,const struct attributes *,uint32_t,
                          const struct string *,uint32_t,uint32_t *);
extern status ZwQueryValueKey(uintptr_t,const struct string *,uint32_t,void *,uint32_t,uint32_t *);
extern status ZwClose(uintptr_t);
static status registry_cycle(const uint16_t *path, uint16_t length, const uint16_t *name)
{
    struct string key = {length,length+2,0,path};
    struct string value = {14,16,0,name};
    struct attributes oa = {48,0,0,&key,0x240,0,0,0};
    uintptr_t h = 0, reopened = 0;
    uint32_t size, payload = 0xc0ffee, output[4], disposition = 0;
    status result = ZwCreateKey(&h,0xf003f,&oa,0,0,0,&disposition);

    /* A previous driver lifetime can leave the key in the namespace. */
    if ((int32_t)result < 0)
        goto done;
    if (!h || !((result == 0 && disposition == 1) ||
                (result == 0x40000000 && disposition == 2))) {
        result = 0xc00a001b;
        goto done;
    }
    disposition = 0;
    result = ZwCreateKey(&reopened,1,&oa,0,0,0,&disposition);
    if ((int32_t)result < 0)
        goto done;
    if (result != 0x40000000 || disposition != 2 || !reopened || reopened == h) {
        result = 0xc00a001c;
        goto done;
    }
    result = 0xc00a0012;
    if (RtlWriteRegistryValue(0,path,name,4,&payload,4) ||
        ZwQueryValueKey(reopened,&value,2,output,sizeof(output),&size) || size != 16 ||
        output[1]!=4 || output[2]!=4 || output[3]!=payload)
        goto done;
    result = 0xc00a0013;
    if (RtlDeleteRegistryValue(0,path,name) ||
        ZwQueryValueKey(h,&value,2,output,sizeof(output),&size)!=0xc0000034 ||
        RtlDeleteRegistryValue(0,path,name)!=0xc0000034)
        goto done;
    result = 0xc00a0014;
    if (RtlWriteRegistryValue(0x40000000,(const uint16_t *)h,name,4,&payload,4) ||
        RtlDeleteRegistryValue(0x40000000,(const uint16_t *)h,name) ||
        ZwQueryValueKey(h,&value,2,output,sizeof(output),&size)!=0xc0000034 ||
        RtlDeleteRegistryValue(0x40000000,(const uint16_t *)(uintptr_t)0xdead,name)!=0xc0000008)
        goto done;
    result = 0;
done:
    if (reopened && reopened != h && ZwClose(reopened) && !result)
        result = 0xc00a001d;
    if (h && ZwClose(h) && !result)
        result = 0xc00a0015;
    return result;
}

extern status IoGetIoAttributionHandle(void *,uint64_t *);
struct report { uint32_t version, reserved; void *context; };
extern void IoReportInterruptActive(const struct report *);
extern void IoReportInterruptInactive(const struct report *);
struct interrupt { uint8_t prefix[0x68]; uint32_t state; uint8_t tail[0xb4]; };
static struct interrupt objects[2];
struct messages {
    uint32_t reserved, count;
    struct { uint8_t prefix[16]; void *object; uint8_t rest[24]; } entries[2];
};
static struct messages messages;
_Static_assert(sizeof(struct interrupt)==0x120, "KINTERRUPT");
_Static_assert(sizeof(struct messages)==0x68, "message table");

static int interrupt_masks(void)
{
    struct report report = {1,0,&objects[0]};
    objects[0].state = 0x44;
    objects[1].state = 0x80;
    IoReportInterruptInactive(&report);
    if (objects[0].state != 0x45 || objects[1].state != 0x80)
        return 0;
    report.version = 4;
    IoReportInterruptActive(&report);
    if (objects[0].state != 0x44)
        return 0;
    report.context = &messages;
    report.version = 3;
    messages.count = 2;
    for (unsigned i=0;i<2;++i)
        messages.entries[i].object = &objects[i];
    IoReportInterruptInactive(&report);
    if (objects[0].state != 0x45 || objects[1].state != 0x81)
        return 0;
    IoReportInterruptActive(&report);
    return objects[0].state == 0x44 && objects[1].state == 0x80;
}

static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

status DriverEntry(void *driver,void *registry)
{
    static const uint16_t key[] = u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\WhiskyIrpTest";
    static const uint16_t name[] = u"Scratch";
    uint64_t guid[2], destination[2], outer[2];
    uint32_t payload = 0, value = 0xabbad00d;
    uint8_t *requestor = KeGetCurrentThread();
    void **verify = (void **)(requestor+0x4c8);
    void *saved = *verify, *device = 0, *old = IoGetActivityIdThread(), *previous = driver;
    uint8_t *irp = IoAllocateIrp(1,0);
    status result = 0;
    (void)registry;
    *(void **)((uint8_t *)driver+0x68) = (void *)anchor;
    if (!irp)
        return 0xc00a0001;
    uint32_t *flags = (uint32_t *)(irp+16);
    uint32_t initial = *flags;
    void *thread = *(void **)(irp+0x98);
#define EXPECT(condition,n) do { if (!(condition)) { result=0xc00a0000U+(n); goto done; } } while (0)
    uint64_t attribution = 0x1234;
    EXPECT(interrupt_masks(),22);
    EXPECT(IoGetIoAttributionHandle(irp,&attribution)==0xc0000225 && attribution==0x1234,23);
    EXPECT(!IoCreateDevice(driver,0,0,0x22,0,0,&device),2);
    uint8_t *extension = *(uint8_t **)((uint8_t *)device+0x138);
    uint32_t *start_flags = (uint32_t *)(extension+0x40);
    uint32_t prior = *start_flags;
    IoSetStartIoAttributes(device,1,0);
    EXPECT(*start_flags == (prior | 0x100),3);
    IoSetStartIoAttributes(device,0,1);
    IoSetStartIoAttributes(device,0,0);
    EXPECT(*start_flags == (prior | 0x300),4);
    *(void **)(irp+0x98)=0;
    IoSetHardErrorOrVerifyDevice(irp,device);
    EXPECT(*verify == saved,5);
    *(void **)(irp+0x98)=requestor;
    IoSetHardErrorOrVerifyDevice(irp,device);
    EXPECT(*verify == device,6);
    for (uint32_t i=0;i<8;i++) {
        *flags = i<<17;
        EXPECT(!IoGetPagingIoPriority(irp),7);
        *flags |= 2;
        EXPECT(IoGetPagingIoPriority(irp)==(i==5?2:1),8);
    }
    *flags=initial;
    IoClearActivityIdThread(outer);
    EXPECT(IoPropagateActivityIdToThread(irp,destination,&previous)==0xc0000225 &&
           previous==driver && IoGetActivityIdThread()==outer,9);
    EXPECT(IoGetGenericIrpExtension(irp,&value,4)==0xc0000225 && value==0xabbad00d,10);
    EXPECT(IoSetGenericIrpExtension(irp,&payload,5,1)==0xc000000d &&
           IoGetGenericIrpExtension(irp,&value,5)==0xc000000d,11);
    EXPECT(!IoSetGenericIrpExtension(irp,&payload,4,0) &&
           IoSetGenericIrpExtension(irp,&value,4,0)==0xc0000021,12);
    EXPECT(!IoGetGenericIrpExtension(irp,&value,2) && value==0xabba0000,13);
    guid[0]=0x1234;
    guid[1]=0x9876;
    EXPECT(!IoSetActivityIdIrp(irp,guid) &&
           !IoGetGenericIrpExtension(irp,&value,4) && !value,14);
    uint8_t *ext = *(uint8_t **)(irp+0xc8);
    EXPECT(ext && !(irp[0x47]&0x80),24);
    *(uint64_t *)(ext+0x10) = 0x12345678abcdefffULL;
    EXPECT(IoGetIoAttributionHandle(irp,&attribution)==0xc0000225 && attribution==0x1234,25);
    ext[2] |= 0x40;
    status found = IoGetIoAttributionHandle(irp,&attribution);
    ext[2] &= ~0x40;
    *(uint64_t *)(ext+0x10) = 0;
    EXPECT(!found && attribution==0x12345678abcdefffULL,26);
    payload=0xc0ffee;
    EXPECT(!IoSetGenericIrpExtension(irp,&payload,3,1) &&
           !IoGetGenericIrpExtension(irp,&value,4) && value==payload,15);
    EXPECT(!IoPropagateActivityIdToThread(irp,destination,&previous) &&
           previous==outer && IoGetActivityIdThread()==destination &&
           destination[0]==guid[0] && destination[1]==guid[1],16);
    IoClearActivityIdThread(previous);
    EXPECT(IoGetActivityIdThread()==outer,17);
    result = registry_cycle(key,sizeof(key)-2,name);
done:
    IoClearActivityIdThread(old);
    *verify=saved;
    *flags=initial;
    *(void **)(irp+0x98)=thread;
    IoFreeIrp(irp);
    if (device)
        IoDeleteDevice(device);
    return result;
}
