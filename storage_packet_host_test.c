// SPDX-License-Identifier: GPL-2.0
/* Compile the production queue code and the PE fixture together. Only
 * the host adapter supplies simulated IRQL, locks and object allocation. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <stdbool.h>
#include <pthread.h>
#include <stdatomic.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef _Atomic(u32) atomic_t;
#define WHISKY_NT_MS_ABI
#define READ_ONCE(a) __atomic_load_n(&(a),__ATOMIC_RELAXED)
#define WRITE_ONCE(a,v) __atomic_store_n(&(a),(v),__ATOMIC_RELAXED)
#define atomic_or(x,p) atomic_fetch_or(p,x)
#define atomic_andnot(x,p) atomic_fetch_and(p,~(u32)(x))
struct list_head { struct list_head *next,*prev; };
#define list_empty(h) ((h)->next==(h))
#define list_first_entry(h,t,m) ((t *)((u8 *)(h)->next - offsetof(t,m)))
#define list_for_each_entry(it,h,m) \
    for (struct list_head *pos=(h)->next; pos!=(h) && ((it)=(void *)pos); pos=pos->next)
static void list_add_tail(struct list_head *entry,struct list_head *before)
{
    entry->prev=before->prev;
    entry->next=before;
    before->prev->next=entry;
    before->prev=entry;
}
static void __list_del(struct list_head *a,struct list_head *b)
{
    assert(a->next->next==b && b->prev->prev==a);
    a->next=b;
    b->prev=a;
}
struct whisky_nt_device_queue { u64 header; struct list_head entries; u64 lock,busy; };
struct whisky_nt_device_object_extension_layout {
    u8 prefix[0x38];
    u32 start_io_count,start_io_key,start_io_flags;
};
struct whisky_nt_driver_object_layout { u8 prefix[0x60]; void *driver_start_io,*unload; };
struct whisky_nt_device_object_layout {
    u64 prefix;
    void *driver_object;
    u8 gap[16];
    void *current_irp;
    u8 gap2[0xa0-0x28];
    struct whisky_nt_device_queue device_queue;
    u8 gap3[0x138-0xc8];
    void *device_object_extension;
};
static _Thread_local unsigned level,locked,cancel_locked;
static pthread_mutex_t cancel_mutex=PTHREAD_MUTEX_INITIALIZER;
static u8 whisky_nt_KeRaiseIrqlToDpcLevel(void)
{
    u8 old=level;
    assert(level<=2);
    level=2;
    return old;
}
static void whisky_nt_KeLowerIrql(u8 old) { assert(old<=level); level=old; }
static void whisky_nt_KeAcquireSpinLockAtDpcLevel(u64 *p)
{
    assert(level==2 && !locked);
    while (__atomic_exchange_n(p,1,__ATOMIC_ACQUIRE)) {}
    locked=1;
}
static void whisky_nt_KeReleaseSpinLockFromDpcLevel(u64 *p)
{
    assert(locked && level==2);
    locked=0;
    __atomic_store_n(p,0,__ATOMIC_RELEASE);
}
static u8 whisky_nt_KeAcquireSpinLockRaiseToDpc(u64 *p)
{
    u8 old=whisky_nt_KeRaiseIrqlToDpcLevel();
    whisky_nt_KeAcquireSpinLockAtDpcLevel(p);
    return old;
}
static void whisky_nt_KeReleaseSpinLock(u64 *p,u8 old)
{
    whisky_nt_KeReleaseSpinLockFromDpcLevel(p);
    whisky_nt_KeLowerIrql(old);
}
static void whisky_nt_IoAcquireCancelSpinLock(u8 *old)
{
    assert(!cancel_locked && !locked);
    *old=whisky_nt_KeRaiseIrqlToDpcLevel();
    assert(!pthread_mutex_lock(&cancel_mutex));
    cancel_locked=1;
}
static void whisky_nt_IoReleaseCancelSpinLock(u8 old)
{
    assert(cancel_locked && !locked);
    cancel_locked=0;
    assert(!pthread_mutex_unlock(&cancel_mutex));
    whisky_nt_KeLowerIrql(old);
}
static void whisky_nt_IoSetCancelRoutine(void *p,void *fn)
{
    assert(cancel_locked);
    __atomic_store_n((void **)((u8 *)p+0x68),fn,__ATOMIC_RELEASE);
}
static void whisky_packet_callback(void *routine,void *device,void *irp,bool cancel)
{
    assert(!locked && level==2 && cancel_locked==cancel);
    ((void (*)(void *,void *))routine)(device,irp);
    assert(!locked && !cancel_locked && level==2);
}
#include "whisky_nt_packet.h"
#include "storage_packet_semantic_test.c"

uint8_t *IoAllocateIrp(uint8_t n,uint8_t quota)
{
    assert(n==1 && !quota);
    return calloc(1,0x118);
}
void IoFreeIrp(void *p) { assert(!((u8 *)p)[0x8c]); free(p); }
u32 IoCreateDevice(void *driver,u32 n,void *name,u32 type,u32 flags,u8 exclusive,void **out)
{
    struct whisky_nt_device_object_layout *d=calloc(1,sizeof(*d));
    assert(!n && !name && type==0x22 && !flags && !exclusive && d);
    d->driver_object=driver;
    d->device_object_extension=calloc(1,sizeof(struct whisky_nt_device_object_extension_layout));
    assert(d->device_object_extension);
    d->device_queue.entries.prev=d->device_queue.entries.next=&d->device_queue.entries;
    *out=d;
    return 0;
}
void IoDeleteDevice(void *p)
{
    struct whisky_nt_device_object_layout *d=p;
    assert(!d->current_irp && !d->device_queue.busy && list_empty(&d->device_queue.entries));
    free(d->device_object_extension);
    free(d);
}
void IoStartPacket(void *d,void *p,const u32 *k,callback c) { whisky_nt_IoStartPacket(d,p,k,c); }
void IoStartNextPacket(void *d,u8 c) { whisky_nt_IoStartNextPacket(d,c); }
void IoSetStartIoAttributes(void *device,u8 defer,u8 nc)
{
    struct whisky_nt_device_object_layout *d=device;
    struct whisky_nt_device_object_extension_layout *e=d->device_object_extension;
    e->start_io_flags |= (defer ? 0x100 : 0) | (nc ? 0x200 : 0);
}
u8 KeRemoveEntryDeviceQueue(void *q,void *e) { return whisky_nt_KeRemoveEntryDeviceQueue(q,e); }
void IoReleaseCancelSpinLock(u8 old) { whisky_nt_IoReleaseCancelSpinLock(old); }
u8 KeGetCurrentIrql(void) {return level;}
u8 KeRaiseIrqlToDpcLevel(void) {return whisky_nt_KeRaiseIrqlToDpcLevel();}
void KeLowerIrql(u8 old) {whisky_nt_KeLowerIrql(old);}
static void *submit(void *arg)
{
    IoStartPacket(owner,arg,NULL,NULL);
    assert(!locked && !cancel_locked && !level);
    return NULL;
}
int main(void)
{
    struct whisky_nt_driver_object_layout driver={0};
    for (unsigned i=0;i<128;++i) {
        assert(DriverEntry(&driver,NULL)==0);
        assert(!locked && !cancel_locked && !level);
    }
    puts("shared packet transitions PASS 128 iterations");
    driver.driver_start_io=start;
    assert(!IoCreateDevice(&driver,0,NULL,0x22,0,0,&owner));
    count=peak=depth=errors=advance=0;
    pthread_t threads[8];
    for (unsigned i=0;i<8;++i) {
        packets[i]=IoAllocateIrp(1,0);
        assert(!pthread_create(threads+i,NULL,submit,packets[i]));
    }
    for (unsigned i=0;i<8;++i)
        assert(!pthread_join(threads[i],NULL));
    assert(count==1);
    advance=1;
    u8 old=KeRaiseIrqlToDpcLevel();
    IoStartNextPacket(owner,0);
    KeLowerIrql(old);
    assert(peak==7 && count==8 && !errors);
    for (unsigned i=0;i<8;++i) {
        unsigned hits=0;
        for (unsigned j=0;j<8;++j)
            hits+=sequence[j]==packets[i];
        assert(hits==1);
        IoFreeIrp(packets[i]);
    }
    IoDeleteDevice(owner);
    puts("concurrent submission and nondeferred recursion PASS");
}
