#include <stdint.h>

typedef int32_t NTSTATUS;

__declspec(dllimport) void KeInitializeGuardedMutex(void *mutex);

typedef struct {
    int32_t count;
    uint32_t reserved0;
    void *owner;
    uint32_t contention, reserved1;
    _Alignas(8) uint8_t event[0x18];
    uint32_t old_irql, reserved2;
} GUARDED_MUTEX;
_Static_assert(sizeof(GUARDED_MUTEX)==0x38,"target guarded mutex layout");
__declspec(dllimport) void KeAcquireGuardedMutex(void *);
__declspec(dllimport) void KeReleaseGuardedMutex(void *);
__declspec(dllimport) void KeAcquireGuardedMutexUnsafe(void *);
__declspec(dllimport) void KeReleaseGuardedMutexUnsafe(void *);
__declspec(dllimport) uint8_t KeTryToAcquireGuardedMutex(void *);
__declspec(dllimport) void ExAcquireFastMutex(void *);
__declspec(dllimport) void ExReleaseFastMutex(void *);
__declspec(dllimport) uint8_t ExTryToAcquireFastMutex(void *);
__declspec(dllimport) void KeEnterGuardedRegion(void);
__declspec(dllimport) void KeLeaveGuardedRegion(void);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) uint8_t KeAreAllApcsDisabled(void);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(uint8_t,uint8_t,const int64_t *);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **,uint32_t,void *,void *,void *,void (*)(void *),void *);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(void *,uint8_t,const int64_t *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
static GUARDED_MUTEX shared_mutex;
static volatile uint32_t inside,worker_status[2];

static void worker(void *opaque)
{
    uintptr_t index=(uintptr_t)opaque;
    uint8_t original=KeGetCurrentIrql();
    NTSTATUS status=0;

    if(index) {
        KeEnterGuardedRegion();
        KeAcquireGuardedMutexUnsafe(&shared_mutex);
        if(KeGetCurrentIrql()!=original)
            status=(NTSTATUS)0xe0010a01;
    } else {
        ExAcquireFastMutex(&shared_mutex);
        if(KeGetCurrentIrql()!=1 || !KeAreAllApcsDisabled() ||
            shared_mutex.old_irql!=original)
            status=(NTSTATUS)0xe0010a02;
    }
    if(__atomic_add_fetch(&inside,1,__ATOMIC_SEQ_CST)!=1 ||
        shared_mutex.owner!=KeGetCurrentThread())
        status=(NTSTATUS)0xe0010a03;
    __atomic_sub_fetch(&inside,1,__ATOMIC_SEQ_CST);
    if(index) {
        KeReleaseGuardedMutexUnsafe(&shared_mutex);
        KeLeaveGuardedRegion();
    } else {
        KeReleaseGuardedMutex(&shared_mutex);
    }
    if(KeGetCurrentIrql()!=original)
        status=(NTSTATUS)0xe0010a04;
    worker_status[index]=(uint32_t)status;
    PsTerminateSystemThread(status);
}

static NTSTATUS verify_operations(void)
{
    const int64_t interval=-10000,timeout=-50000000;
    void *threads[2]={0,0};
    uint8_t original=KeGetCurrentIrql();
    NTSTATUS status=0;

    KeInitializeGuardedMutex(&shared_mutex);
    shared_mutex.old_irql=0x12345678;
    if(!KeTryToAcquireGuardedMutex(&shared_mutex) ||
        shared_mutex.count || shared_mutex.owner!=KeGetCurrentThread() ||
        shared_mutex.old_irql!=original || KeGetCurrentIrql()!=1)
        return (NTSTATUS)0xe0010a05;
    if(ExTryToAcquireFastMutex(&shared_mutex) || KeGetCurrentIrql()!=1 ||
        shared_mutex.old_irql!=original || shared_mutex.contention ||
        shared_mutex.owner!=KeGetCurrentThread())
        status=(NTSTATUS)0xe0010a06;
    ExReleaseFastMutex(&shared_mutex);
    if(status || KeGetCurrentIrql()!=original || shared_mutex.count!=1)
        return status ? status : (NTSTATUS)0xe0010a07;
    KeAcquireGuardedMutex(&shared_mutex);
    if(KeGetCurrentIrql()!=1 || shared_mutex.old_irql!=original)
        status=(NTSTATUS)0xe0010a08;
    KeReleaseGuardedMutex(&shared_mutex);
    if(status || KeGetCurrentIrql()!=original)
        return status ? status : (NTSTATUS)0xe0010a09;
    KeEnterGuardedRegion();
    KeAcquireGuardedMutexUnsafe(&shared_mutex);
    for(uintptr_t index=0;index<2;++index) {
        worker_status[index]=0xe0010a0a;
        status=PsCreateSystemThread(&threads[index],0x100000,0,0,0,worker,(void *)index);
        if(status) break;
    }
    if(!status) {
        unsigned attempt;
        for(attempt=0;attempt<2000;++attempt) {
            if(__atomic_load_n(&shared_mutex.count,__ATOMIC_ACQUIRE)==8)
                break;
            KeDelayExecutionThread(0,0,&interval);
        }
        if(attempt==2000 || shared_mutex.contention!=2 ||
            shared_mutex.owner!=KeGetCurrentThread())
            status=(NTSTATUS)0xe0010a0b;
        if(KeTryToAcquireGuardedMutex(&shared_mutex) || KeGetCurrentIrql()!=original ||
            shared_mutex.count!=8 || shared_mutex.contention!=2 ||
            shared_mutex.owner!=KeGetCurrentThread())
            status=(NTSTATUS)0xe0010a0c;
    }
    KeReleaseGuardedMutexUnsafe(&shared_mutex);
    KeLeaveGuardedRegion();
    for(unsigned index=0;index<2;++index) {
        if(threads[index]) {
            NTSTATUS waited=ZwWaitForSingleObject(threads[index],0,&timeout);
            NTSTATUS closed=ZwClose(threads[index]);
            if(!status) status=waited ? waited : closed ? closed : (NTSTATUS)worker_status[index];
        }
    }
    if(!status && (inside || shared_mutex.count!=1 || shared_mutex.owner ||
        shared_mutex.contention!=2 || KeGetCurrentIrql()!=original))
        status=(NTSTATUS)0xe0010a0d;
    return status;
}

static uint8_t relocation_anchor;
static uint8_t *volatile relocated_anchor = &relocation_anchor;

static void DriverUnload(void *driver_object)
{
    (void)driver_object;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    uint64_t guarded_mutex[7] __attribute__((aligned(8)));
    uint8_t *bytes = (uint8_t *)guarded_mutex;

    (void)driver_object;
    (void)registry_path;
    *(void **)((uint8_t *)driver_object + 0x68) = DriverUnload;
    if (relocated_anchor != &relocation_anchor)
        return (NTSTATUS)0xc002016f;
    for (unsigned int index = 0; index < sizeof(guarded_mutex); ++index)
        bytes[index] = 0xa5;

    KeInitializeGuardedMutex(guarded_mutex);

    if (*(uint32_t *)(bytes + 0x00) != 1)
        return (NTSTATUS)0xc0020170;
    if (*(uint64_t *)(bytes + 0x08) != 0)
        return (NTSTATUS)0xc0020174;
    if (*(uint32_t *)(bytes + 0x10) != 0)
        return (NTSTATUS)0xc0020175;
    if (*(uint32_t *)(bytes + 0x18) != 0xa5060001U)
        return (NTSTATUS)0xc0020176;
    if (*(uint32_t *)(bytes + 0x1c) != 0)
        return (NTSTATUS)0xc0020177;
    if (*(uintptr_t *)(bytes + 0x20) != (uintptr_t)(bytes + 0x20))
        return (NTSTATUS)0xc0020178;
    if (*(uintptr_t *)(bytes + 0x28) != (uintptr_t)(bytes + 0x20))
        return (NTSTATUS)0xc0020179;

    for (unsigned int index = 0x04; index < 0x08; ++index)
        if (bytes[index] != 0xa5)
            return (NTSTATUS)0xc0020171;
    for (unsigned int index = 0x14; index < 0x18; ++index)
        if (bytes[index] != 0xa5)
            return (NTSTATUS)0xc0020172;
    if (bytes[0x1b] != 0xa5)
        return (NTSTATUS)0xc0020173;

    for (unsigned int index = 0x30; index < sizeof(guarded_mutex); ++index)
        if (bytes[index] != 0xa5)
            return (NTSTATUS)0xe0010a0e;
    return verify_operations();
}
