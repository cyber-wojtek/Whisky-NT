// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t status_t;
typedef uintptr_t handle_t;
extern void *PsGetCurrentProcess(void);
extern uintptr_t PsGetCurrentProcessId(void);
extern uint8_t PsIsSystemProcess(void *);
extern status_t PsChargeProcessPoolQuota(void *, uint32_t, uint64_t);
extern status_t PsChargeProcessPagedPoolQuota(void *, uint64_t);
extern status_t PsChargeProcessNonPagedPoolQuota(void *, uint64_t);
extern void PsChargePoolQuota(void *, uint32_t, uint64_t);
extern void PsReturnPoolQuota(void *, uint32_t, uint64_t);
extern void PsReturnProcessPagedPoolQuota(void *, uint64_t);
extern void PsReturnProcessNonPagedPoolQuota(void *, uint64_t);
extern uint8_t KfRaiseIrql(uint8_t);
extern void KeLowerIrql(uint8_t);
extern uint8_t KeGetCurrentIrql(void);
extern status_t PsCreateSystemThread(handle_t *, uint32_t, const void *, handle_t,
                                    void *, void (*)(void *), void *);
__declspec(noreturn) void PsTerminateSystemThread(status_t);
extern status_t ZwWaitForSingleObject(handle_t, uint8_t, const int64_t *);
extern status_t ZwClose(handle_t);
extern intptr_t ObfReferenceObject(void *);
extern void ObfDereferenceObject(void *);
extern status_t PsSetCreateProcessNotifyRoutine(void (*)(uintptr_t,uintptr_t,uint8_t),uint8_t);
extern status_t KeDelayExecutionThread(uint8_t,uint8_t,const int64_t *);
extern uint32_t DbgPrintEx(uint32_t,uint32_t,const char *,...);

struct record { uint32_t code, flags; void *nested, *address; uint32_t count, pad; uint64_t parameters[15]; };
struct pointers { struct record *record; void *context; };
static uint32_t caught, caught_flags;
static uint64_t caught_fault;
static long filter(struct pointers *p)
{
    caught = p->record->code;
    caught_flags = p->record->flags;
    caught_fault = p->record->count > 1 ? p->record->parameters[1] : 0;
    return 1;
}
static uint64_t word(const void *body, unsigned off)
{
    return __atomic_load_n((const uint64_t *)((const uint8_t *)body+off),__ATOMIC_ACQUIRE);
}
static uint64_t flags(void)
{
    uint64_t value;
    __asm__ volatile("pushfq; popq %0" : "=r"(value));
    return value;
}
static uint8_t *parent, *block, *child;
static uint32_t child_ready;
static status_t child_status, system_status;
static const int64_t tick=-100000;
static uint32_t count(unsigned off)
{
    return __atomic_load_n((const uint32_t *)(block+off),__ATOMIC_ACQUIRE);
}
static void system_thread(void *unused)
{
    void *process=PsGetCurrentProcess();
    uint64_t nonpaged=word(block,0),paged=word(block,0x80);
    (void)unused;
    if (!PsIsSystemProcess(process) || PsGetCurrentProcessId()!=4 ||
        PsChargeProcessPagedPoolQuota(process,UINT64_MAX) ||
        PsChargeProcessNonPagedPoolQuota(process,UINT64_MAX) ||
        PsChargeProcessPoolQuota(process,513,UINT64_MAX))
        system_status=0xc1320010;
    PsChargePoolQuota(process,1,UINT64_MAX);
    PsReturnPoolQuota(process,513,UINT64_MAX);
    PsReturnProcessPagedPoolQuota(process,UINT64_MAX);
    PsReturnProcessNonPagedPoolQuota(process,UINT64_MAX);
    if (word(process,0x470) || word(process,0x478) ||
        word(block,0)!=nonpaged || word(block,0x80)!=paged)
        system_status=0xc1320011;
    DbgPrintEx(0,0,"W132 System exemption status=%08x usage_unchanged=1\n",system_status);
    PsTerminateSystemThread(0);
}
static status_t arithmetic(void)
{
    handle_t thread=0;
    status_t status;
    __try { PsChargeProcessPagedPoolQuota(0,1); }
    __except(filter(_exception_info())) { }
    DbgPrintEx(0,0,"W132 null read status=%08x fault=%llx flags=%x\n",caught,caught_fault,caught_flags);
    if (caught!=0xc0000005 || caught_flags || caught_fault!=0x568)
        return 0xc1320026;
    caught=0;
    __try { PsReturnProcessPagedPoolQuota(0,1); }
    __except(filter(_exception_info())) { }
    if (caught!=0xc0000005 || caught_flags || caught_fault!=0x568)
        return 0xc1320027;
    if (PsChargeProcessNonPagedPoolQuota(parent,0x101) ||
        PsChargeProcessPagedPoolQuota(parent,0x203) ||
        PsChargeProcessPoolQuota(parent,513,0x307) ||
        PsChargeProcessPoolQuota(parent,1,0x409))
        return 0xc1320001;
    PsChargePoolQuota(parent,0,0x50b);
    if (word(parent,0x470)!=0x913 || word(parent,0x478)!=0x60c ||
        word(parent,0x480)!=0x913 || word(parent,0x488)!=0x60c ||
        word(block,0)!=0x913 || word(block,8)!=0x913 ||
        word(block,0x80)!=0x60c || word(block,0x88)!=0x60c || word(parent,0x818))
        return 0xc1320002;
    PsReturnProcessNonPagedPoolQuota(parent,0x101);
    PsReturnProcessPagedPoolQuota(parent,0x203);
    PsReturnPoolQuota(parent,513,0x307);
    PsReturnPoolQuota(parent,1,0x409);
    PsReturnPoolQuota(parent,0,0x50b);
    if (word(parent,0x470) || word(parent,0x478) || word(block,0) || word(block,0x80))
        return 0xc1320003;
    DbgPrintEx(0,0,"W132 arithmetic nonpaged_peak=913 paged_peak=60c cache=0\n");
    for (uint8_t level=0;level<=2;++level) {
        uint8_t previous=KfRaiseIrql(level);
        uint64_t interrupt=flags()&0x200;
        uint32_t valid=1;
        for (unsigned i=0;i<32;++i) {
            if (PsChargeProcessNonPagedPoolQuota(parent,1) ||
                PsChargeProcessPagedPoolQuota(parent,2) ||
                PsChargeProcessPoolQuota(parent,UINT32_MAX,3))
                valid=0;
            if (word(parent,0x470)!=4 || word(parent,0x478)!=2)
                valid=0;
            PsReturnProcessNonPagedPoolQuota(parent,1);
            PsReturnProcessPagedPoolQuota(parent,2);
            PsReturnPoolQuota(parent,UINT32_MAX,3);
            if (KeGetCurrentIrql()!=level || (flags()&0x200)!=interrupt)
                valid=0;
        }
        KeLowerIrql(previous);
        if (!valid || word(parent,0x470) || word(parent,0x478) || word(block,0) || word(block,0x80))
            return 0xc1320004;
        DbgPrintEx(0,0,"W132 direct quota irql=%u rounds=32 state=preserved\n",level);
    }
    status=PsCreateSystemThread(&thread,0x1fffff,0,0,0,system_thread,0);
    if (status)
        return status;
    status=ZwWaitForSingleObject(thread,0,0);
    ZwClose(thread);
    if (status || system_status)
        return status?status:system_status;
    if (PsChargeProcessNonPagedPoolQuota(parent,UINT64_MAX) ||
        PsChargeProcessNonPagedPoolQuota(parent,0) ||
        PsChargeProcessNonPagedPoolQuota(parent,1)!=0xc0000044 ||
        word(parent,0x470)!=UINT64_MAX || word(block,0)!=UINT64_MAX)
        return 0xc1320005;
    __try {
        PsChargePoolQuota(parent,0,1);
    } __except(filter(_exception_info())) { }
    if (caught!=0xc0000044 || !(caught_flags&1) ||
        word(parent,0x470)!=UINT64_MAX || word(block,0)!=UINT64_MAX)
        return 0xc1320006;
    PsReturnProcessNonPagedPoolQuota(parent,UINT64_MAX);
    if (PsChargeProcessPagedPoolQuota(parent,UINT64_MAX) ||
        PsChargeProcessPoolQuota(parent,1,1)!=0xc0000044 ||
        word(parent,0x478)!=UINT64_MAX || word(block,0x80)!=UINT64_MAX)
        return 0xc1320007;
    PsReturnProcessPagedPoolQuota(parent,UINT64_MAX);
    if (word(parent,0x470) || word(parent,0x478) || word(block,0) || word(block,0x80) ||
        word(parent,0x480)!=UINT64_MAX || word(parent,0x488)!=UINT64_MAX || word(parent,0x818))
        return 0xc1320008;
    DbgPrintEx(0,0,"W132 overflow unchanged=1 raised=c0000044 noncontinuable=1 peaks=max usage=0\n");
    return 0;
}
static void notify(uintptr_t creator,uintptr_t id,uint8_t create)
{
    (void)creator;
    if (!create || id!=PsGetCurrentProcessId() || __atomic_load_n(&child_ready,__ATOMIC_ACQUIRE)!=1)
        return;
    child=PsGetCurrentProcess();
    ObfReferenceObject(child);
    child_status=PsChargeProcessPagedPoolQuota(child,0x123);
    DbgPrintEx(0,0,"W132 child charged id=%llx usage=%llx status=%08x\n",id,word(child,0x478),child_status);
    __atomic_store_n(&child_ready,2,__ATOMIC_RELEASE);
}
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *)=unload;
status_t DriverEntry(void *driver,void *registry)
{
    status_t status;
    uint32_t references,processes;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver+0x68)=anchor;
    parent=PsGetCurrentProcess();block=(void *)(uintptr_t)word(parent,0x568);
    if (!block || PsIsSystemProcess(parent) || word(block,0) || word(block,0x80))
        return 0xc1320020;
    status=arithmetic();
    if (status)
        goto refund;
    references=count(0x200);processes=count(0x204);
    status=PsSetCreateProcessNotifyRoutine(notify,0);
    if (status)
        goto refund;
    __atomic_store_n(&child_ready,1,__ATOMIC_RELEASE);
    DbgPrintEx(0,0,"W132 child ready references=%u processes=%u\n",references,processes);
    for (unsigned i=0;i<1000 && __atomic_load_n(&child_ready,__ATOMIC_ACQUIRE)!=2;++i)
        KeDelayExecutionThread(0,0,&tick);
    if (!child || child_status) {status=child?child_status:0xc1320021;goto done;}
    for (unsigned i=0;i<1000 && count(0x204)!=processes;++i)
        KeDelayExecutionThread(0,0,&tick);
    if (count(0x204)!=processes || count(0x200)!=references+1 || word(child,0x478)!=0x123 || word(block,0x80)!=0x123) {
        status=0xc1320022;goto done;
    }
    PsReturnProcessPagedPoolQuota(child,0x123);
    if (word(child,0x478) || word(block,0x80) || word(child,0x818)) {status=0xc1320023;goto done;}
    DbgPrintEx(0,0,"W132 exited process late return usage=0 cache=0 references=%u processes=%u\n",count(0x200),count(0x204));
done:
    __atomic_store_n(&child_ready,0,__ATOMIC_RELEASE);
    if (PsSetCreateProcessNotifyRoutine(notify,1) && !status)status=0xc1320024;
    if (child) {
        uint64_t usage=word(child,0x478);
        if (usage)PsReturnProcessPagedPoolQuota(child,usage);
        ObfDereferenceObject(child);
    }
    for (unsigned i=0;i<1000 && count(0x200)!=references;++i)KeDelayExecutionThread(0,0,&tick);
    if (!status && count(0x200)!=references)status=0xc1320025;
refund:
    if (word(parent,0x470))PsReturnProcessNonPagedPoolQuota(parent,word(parent,0x470));
    if (word(parent,0x478))PsReturnProcessPagedPoolQuota(parent,word(parent,0x478));
    DbgPrintEx(0,0,"W132 complete status=%08x usage=%llx,%llx\n",status,word(block,0),word(block,0x80));
    return status;
}

#define CONTENDERS 4
struct contender { uint8_t *process; status_t status; unsigned phase; };
static struct contender contenders[CONTENDERS];
static unsigned contender_count, contender_gate;
static void concurrent_notify(uintptr_t creator,uintptr_t id,uint8_t create)
{
    unsigned index;
    struct contender *state;
    (void)creator;
    if (!create || id!=PsGetCurrentProcessId())return;
    index=__atomic_fetch_add(&contender_count,1,__ATOMIC_RELAXED);
    if (index>=CONTENDERS)return;
    state=&contenders[index];state->process=PsGetCurrentProcess();
    ObfReferenceObject(state->process);
    __atomic_store_n(&state->phase,1,__ATOMIC_RELEASE);
    for (unsigned i=0;i<1000 && !__atomic_load_n(&contender_gate,__ATOMIC_ACQUIRE);++i)
        KeDelayExecutionThread(0,0,&tick);
    if (!__atomic_load_n(&contender_gate,__ATOMIC_ACQUIRE))state->status=0xc1320030;
    for (unsigned round=0;!state->status && round<128;++round) {
        if (PsChargeProcessNonPagedPoolQuota(state->process,0x101) ||
            PsChargeProcessPagedPoolQuota(state->process,0x203)) {
            state->status=0xc1320031;break;
        }
        PsChargePoolQuota(state->process,513,0x307);
        if (word(state->process,0x470)!=0x408 || word(state->process,0x478)!=0x203)
            state->status=0xc1320032;
        PsReturnPoolQuota(state->process,513,0x408);
        PsReturnPoolQuota(state->process,1,0x203);
        KeDelayExecutionThread(0,0,&tick);
    }
    if (!state->status && (PsChargeProcessNonPagedPoolQuota(state->process,0x408) ||
                          PsChargeProcessPagedPoolQuota(state->process,0x203)))
        state->status=0xc1320033;
    __atomic_store_n(&state->phase,2,__ATOMIC_RELEASE);
}
static int all_at(unsigned phase)
{
    for (unsigned wait=0;wait<1000;++wait) {
        unsigned n=0;
        for (unsigned i=0;i<CONTENDERS;++i)
            n+=__atomic_load_n(&contenders[i].phase,__ATOMIC_ACQUIRE)>=phase;
        if (n==CONTENDERS)return 1;
        KeDelayExecutionThread(0,0,&tick);
    }
    return 0;
}
status_t ConcurrentEntry(void *driver,void *registry)
{
    uint32_t references,processes;
    status_t status=0;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver+0x68)=anchor;
    parent=PsGetCurrentProcess();block=(void *)(uintptr_t)word(parent,0x568);
    if (!block || word(block,0) || word(block,0x80))return 0xc1320034;
    references=count(0x200);processes=count(0x204);
    status=PsSetCreateProcessNotifyRoutine(concurrent_notify,0);
    if (status)return status;
    DbgPrintEx(0,0,"W132 concurrent ready children=4 rounds=128\n");
    if (!all_at(1)) {status=0xc1320035;goto done_concurrent;}
    __atomic_store_n(&contender_gate,1,__ATOMIC_RELEASE);
    if (!all_at(2)) {status=0xc1320036;goto done_concurrent;}
    for (unsigned i=0;i<CONTENDERS;++i)
        if (contenders[i].status || word(contenders[i].process,0x470)!=0x408 ||
            word(contenders[i].process,0x478)!=0x203 || word(contenders[i].process,0x480)!=0x408 ||
            word(contenders[i].process,0x488)!=0x203 || word(contenders[i].process,0x818)) {
            status=0xc1320037;goto done_concurrent;
        }
    if (word(block,0)!=0x1020 || word(block,8)!=0x1020 || word(block,0x80)!=0x80c ||
        word(block,0x88)!=0x80c || count(0x200)!=references+4 || count(0x204)!=processes+4) {
        status=0xc1320038;goto done_concurrent;
    }
    DbgPrintEx(0,0,"W132 concurrent held nonpaged=1020 paged=80c peaks=exact cache=0\n");
    for (unsigned i=0;i<1000 && count(0x204)!=processes;++i)KeDelayExecutionThread(0,0,&tick);
    if (count(0x204)!=processes || count(0x200)!=references+4 || word(block,0)!=0x1020 || word(block,0x80)!=0x80c) {
        status=0xc1320039;goto done_concurrent;
    }
    DbgPrintEx(0,0,"W132 concurrent exited retained=4 nonpaged=1020 paged=80c processes=baseline\n");
    for (unsigned i=0;i<CONTENDERS;++i) {
        PsReturnProcessNonPagedPoolQuota(contenders[i].process,0x408);
        PsReturnProcessPagedPoolQuota(contenders[i].process,0x203);
    }
    if (word(block,0) || word(block,0x80))status=0xc132003a;
done_concurrent:
    __atomic_store_n(&contender_gate,1,__ATOMIC_RELEASE);
    if (PsSetCreateProcessNotifyRoutine(concurrent_notify,1) && !status)status=0xc132003b;
    for (unsigned i=0;i<CONTENDERS;++i) {
        uint8_t *process=contenders[i].process;
        if (!process)continue;
        if (word(process,0x470))PsReturnProcessNonPagedPoolQuota(process,word(process,0x470));
        if (word(process,0x478))PsReturnProcessPagedPoolQuota(process,word(process,0x478));
        ObfDereferenceObject(process);
    }
    for (unsigned i=0;i<1000 && count(0x200)!=references;++i)KeDelayExecutionThread(0,0,&tick);
    if (!status && (count(0x200)!=references || count(0x204)!=processes))status=0xc132003c;
    DbgPrintEx(0,0,"W132 concurrent complete status=%08x usage=%llx,%llx references=%u processes=%u\n",
               status,word(block,0),word(block,0x80),count(0x200),count(0x204));
    return status;
}
