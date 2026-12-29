// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
struct string { uint16_t length, capacity; uint32_t pad; const char *data; };
struct group { uint64_t mask; uint16_t group, pad[3]; };
struct processor { uint16_t group; uint8_t number, pad; };
struct item {
    void *next, *prev, *worker, *self, *routine, *object, *context, *thread;
    uint32_t extended;
    uint8_t activity[16];
    uint32_t pad;
};
_Static_assert(sizeof(struct item)==0x58, "IO_WORKITEM");
extern void RtlInitString(struct string *, const char *);
extern void RtlInitAnsiString(struct string *, const char *);
extern uint16_t KeGetCurrentNodeNumber(void);
extern uint32_t KeGetCurrentProcessorNumberEx(struct processor *);
extern void KeQueryNodeActiveAffinity(uint16_t, struct group *, uint16_t *);
extern uint8_t KeRaiseIrqlToDpcLevel(void);
extern void KeLowerIrql(uint8_t);
extern uint32_t IoSizeofWorkItem(void);
extern void IoInitializeWorkItem(void *,struct item *);
extern void IoUninitializeWorkItem(struct item *);
extern struct item *IoAllocateWorkItem(void *);
extern void IoFreeWorkItem(struct item *);
extern void IoQueueWorkItemEx(struct item *,void (*)(void *,void *,struct item *),uint32_t,void *);
extern uint32_t KeDelayExecutionThread(uint8_t,uint8_t,const int64_t *);
static char text[0x10002];
static struct { uint64_t before; struct item io; uint64_t after; } storage;
static unsigned completed, errors;
static void *owner;
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static int topology(void)
{
    struct processor cpu;
    struct group group;
    uint16_t count;
    uint8_t old = KeRaiseIrqlToDpcLevel();
    uint16_t node = KeGetCurrentNodeNumber();
    KeGetCurrentProcessorNumberEx(&cpu);
    KeQueryNodeActiveAffinity(node,&group,&count);
    KeLowerIrql(old);
    return count && group.group == cpu.group && cpu.number < 64 &&
           (group.mask & ((uint64_t)1 << cpu.number));
}

static void callback(void *object, void *context, struct item *item)
{
    if (object != owner || item != &storage.io || context != &completed ||
        item->next || item->routine != (void *)callback || item->context != context ||
        !item->extended || !topology())
        ++errors;
    IoUninitializeWorkItem(item);
    __atomic_add_fetch(&completed,1,__ATOMIC_RELEASE);
}

static int strings(unsigned size)
{
    struct string a,b;
    unsigned expected = size >= 65535 ? 65534 : size;
    text[size] = 0;
    a.pad = b.pad = 123;
    RtlInitString(&a,text);
    RtlInitAnsiString(&b,text);
    text[size] = 'a';
    return a.data == text && b.data == text && !a.pad && !b.pad &&
           a.length == expected && a.capacity == expected + 1 &&
           a.length == b.length && a.capacity == b.capacity;
}

uint32_t DriverEntry(void *driver,void *path)
{
    struct string a;
    struct item *io = &storage.io, *allocated;
    const int64_t delay = -10000;
    (void)path;
    *(void **)((uint8_t *)driver+0x68) = (void *)anchor;
    owner = driver;
    RtlInitString(&a,0);
    if (a.length || a.capacity || a.pad || a.data)
        return 0xc0090001;
    for (unsigned i=0;i<sizeof(text);++i)
        text[i] = 'a';
    if (!strings(0) || !strings(1) || !strings(65534) || !strings(65535) || !strings(65536))
        return 0xc0090002;
    if (!topology() || IoSizeofWorkItem() != sizeof(*io))
        return 0xc0090003;
    allocated = IoAllocateWorkItem(driver);
    if (!allocated)
        return 0xc0090004;
    int valid = allocated->worker && allocated->object == driver &&
        allocated->self == allocated && !allocated->next && !allocated->thread &&
        allocated->extended == 1;
    IoFreeWorkItem(allocated);
    if (!valid)
        return 0xc0090005;
    storage.before = storage.after = 0xa55a55aa;
    for (unsigned i=1;i<=8;++i) {
        io->prev = (void *)(uintptr_t)0x1234;
        IoInitializeWorkItem(driver,io);
        if (io->object != driver || !io->worker || io->self != io ||
            io->next || io->thread || io->extended != 1 || (uintptr_t)io->prev != 0x1234)
            return 0xc0090006;
        IoQueueWorkItemEx(io,callback,1,&completed);
        for (unsigned n=0;n<2000 && __atomic_load_n(&completed,__ATOMIC_ACQUIRE)<i;++n)
            KeDelayExecutionThread(0,0,&delay);
        if (__atomic_load_n(&completed,__ATOMIC_ACQUIRE)!=i || errors ||
            storage.before != 0xa55a55aa || storage.after != 0xa55a55aa)
            return 0xc0090007;
    }
    return 0;
}
