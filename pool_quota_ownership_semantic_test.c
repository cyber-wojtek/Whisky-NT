// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t status_t;
extern void *ExAllocatePoolWithQuotaTag(uint32_t,uintptr_t,uint32_t);
extern void *ExAllocatePoolWithTag(uint32_t,uintptr_t,uint32_t);
extern void ExFreePoolWithTag(void *,uint32_t);
extern void *PsGetCurrentProcess(void);
extern uintptr_t PsGetCurrentProcessId(void);
extern uint8_t PsIsSystemProcess(void *);
extern status_t PsChargeProcessPoolQuota(void *,uint32_t,uint64_t);
extern void PsReturnPoolQuota(void *,uint32_t,uint64_t);
extern uint8_t KfRaiseIrql(uint8_t);
extern void KeLowerIrql(uint8_t);
extern uint8_t KeGetCurrentIrql(void);
extern uint32_t KeGetRecommendedSharedDataAlignment(void);
extern status_t PsCreateSystemThread(uintptr_t *,uint32_t,const void *,uintptr_t,
                                    void *,void (*)(void *),void *);
__declspec(noreturn) void PsTerminateSystemThread(status_t);
extern status_t ZwWaitForSingleObject(uintptr_t,uint8_t,const int64_t *);
extern status_t ZwClose(uintptr_t);
extern status_t PsSetCreateProcessNotifyRoutine(void (*)(uintptr_t,uintptr_t,uint8_t),uint8_t);
extern intptr_t ObfReferenceObject(void *);
extern void ObfDereferenceObject(void *);
extern status_t KeDelayExecutionThread(uint8_t,uint8_t,const int64_t *);
extern uint32_t DbgPrintEx(uint32_t,uint32_t,const char *,...);
#define TAG 0x34315751
struct record {uint32_t code,flags;void *nested,*address;uint32_t count,pad;uint64_t args[15];};
struct pointers {struct record *record;void *context;};
static uint32_t caught,caught_flags;
static long filter(struct pointers *p)
{
    caught=p->record->code;caught_flags=p->record->flags;return 1;
}
static uint64_t word(const void *p,unsigned off)
{
    return __atomic_load_n((const uint64_t *)((const uint8_t *)p+off),__ATOMIC_ACQUIRE);
}
static uint64_t flags(void)
{
    uint64_t f;__asm__ volatile("pushfq; popq %0":"=r"(f));return f;
}
static uint8_t *parent,*block;
static uint32_t count(unsigned off)
{
    return __atomic_load_n((const uint32_t *)(block+off),__ATOMIC_ACQUIRE);
}
static int valid(void *p) {return (uintptr_t)p>=0xffff800000000000ULL;}
static void release(void *p) {if(valid(p))ExFreePoolWithTag(p,TAG);}
static const int64_t tick=-100000;
static void *foreign[3];
static status_t system_status;
static void system_thread(void *unused)
{
    void *process=PsGetCurrentProcess();
    uint64_t held[2]={word(block,0),word(block,0x80)};
    static const uint32_t types[]={0x208,9,0x20c,13};
    (void)unused;
    if (!PsIsSystemProcess(process)||PsGetCurrentProcessId()!=4)system_status=0xc1340010;
    for(unsigned i=0;i<4;++i) {
        void *p=ExAllocatePoolWithQuotaTag(types[i],0x400,TAG);
        if(!valid(p)||word(process,0x470)||word(process,0x478)||
           word(block,0)!=held[0]||word(block,0x80)!=held[1])system_status=0xc1340011;
        release(p);
    }
    for(unsigned i=0;i<3;++i)release(foreign[i]);
    if(word(parent,0x470)||word(parent,0x478)||word(block,0)||word(block,0x80))system_status=0xc1340012;
    DbgPrintEx(0,0,"W134 System allocations=4 foreign_frees=3 status=%08x usage=0,0\n",system_status);
    PsTerminateSystemThread(0);
}
static status_t geometry(void)
{
    /* Golden counts from exact header publication and saved class tables;
     * the last columns include 0x40 padding and its cutoff removal. */
    static const struct {uintptr_t size;uint16_t plain,cache;} cases[]={
        {0,0x20,0x60},{1,0x20,0x60},{15,0x20,0x60},{16,0x20,0x60},{17,0x30,0x70},
        {0x1f0,0x200,0x240},{0x1f1,0x210,0x250},{0x200,0x210,0x250},
        {0x3f0,0x400,0x440},{0x3f1,0x440,0x480},{0x400,0x440,0x480},
        {0x7f0,0x800,0x880},{0x7f1,0x880,0x880},{0x800,0x880,0x880},
        {0xf70,0xf80,0xfc0},{0xf71,0xf90,0xfd0},{0xf90,0xfa0,0xfe0},
        {0xf91,0xfb0,0xfb0},{0xfd0,0xfe0,0xfe0},{0xfd1,0xff0,0xff0},{0xfe0,0xff0,0xff0},
        {0xfe1,0,0},{0xfff,0,0},{0x1000,0,0},{0x1001,0,0},{0x10000,0,0},
    };
    uintptr_t thread=0;
    if(KeGetRecommendedSharedDataAlignment()!=64)return 0xc13400ff;
    for(unsigned kind=0;kind<4;++kind)for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
        unsigned paged=kind&1,cache=kind>>1;
        uint32_t type=(paged?9:0x208)|(cache?4:0);
        uint64_t expected=cache?cases[i].cache:cases[i].plain;
        uintptr_t size=cases[i].size;
        void *p=ExAllocatePoolWithQuotaTag(type,size,TAG);
        if(!valid(p))return 0xc1340002;
        int ok=word(parent,0x470+paged*8)==expected&&word(block,paged*0x80)==expected&&
               word(parent,0x470+(1-paged)*8)==0&&word(block,(1-paged)*0x80)==0;
        if(size>0xfe0&&((uintptr_t)p&0xfff))ok=0;
        ((volatile uint8_t *)p)[0]=0xa5;((volatile uint8_t *)p)[size?size-1:0]=0x5a;
        release(p);
        if(!ok||word(parent,0x470)||word(parent,0x478)||word(block,0)||word(block,0x80)) {
            DbgPrintEx(0,0,"W134 geometry failed type=%x size=%llx expected=%llx\n",type,size,expected);
            return 0xc1340001;
        }
    }
    void *ordinary=ExAllocatePoolWithTag(0x200,0x400,TAG);
    if(!valid(ordinary))return 0xc1340003;
    int ordinary_ok=!word(parent,0x470)&&!word(block,0);release(ordinary);
    if(!ordinary_ok)return 0xc1340004;
    for(unsigned i=0;i<3;++i) {
        foreign[i]=ExAllocatePoolWithQuotaTag(i==1?9:(i==2?8:0x208),0x400,TAG);
        if(!valid(foreign[i])) {for(unsigned j=0;j<=i;++j)release(foreign[j]);return 0xc1340005;}
    }
    if(word(parent,0x470)!=0x880||word(parent,0x478)!=0x440)return 0xc1340006;
    status_t status=PsCreateSystemThread(&thread,0x1fffff,0,0,0,system_thread,0);
    if(status) {for(unsigned i=0;i<3;++i)release(foreign[i]);return status;}
    status=ZwWaitForSingleObject(thread,0,0);ZwClose(thread);
    if(status||system_status)return status?status:system_status;
    for(uint8_t level=0;level<=2;++level) {
        void *code=ExAllocatePoolWithQuotaTag(8,16,TAG);
        static const uint8_t bytes[]={0xf3,0x0f,0x1e,0xfa,0xb8,0x39,5,0,0,0xc3};
        if(!valid(code))return 0xc1340007;
        for(unsigned i=0;i<sizeof(bytes);++i)((volatile uint8_t *)code)[i]=bytes[i];
        uint8_t old=KfRaiseIrql(level);uint64_t interrupt=flags()&0x200;
        void *p=ExAllocatePoolWithQuotaTag(0x208,0x101,TAG);
        int ok=valid(p)&&word(parent,0x470)==0x140&&((unsigned (*)(void))code)()==1337;
        release(p);release(code);
        ok=ok&&!word(parent,0x470)&&!word(block,0)&&KeGetCurrentIrql()==level&&(flags()&0x200)==interrupt;
        KeLowerIrql(old);
        if(!ok)return 0xc1340008;
        DbgPrintEx(0,0,"W134 quota irql=%u executable=1337 immediate_return=1 state=preserved\n",level);
    }
    DbgPrintEx(0,0,"W134 geometry cases=104 ordinary_exempt=1 alignment=64\n");
    return 0;
}
static status_t denial(void)
{
    for(unsigned paged=0;paged<2;++paged) {
        uint64_t fill=UINT64_MAX-word(block,paged*0x80);
        status_t status=PsChargeProcessPoolQuota(parent,paged,fill);
        if(status)return status;
        uint64_t usage=word(parent,0x470+paged*8),peak=word(parent,0x480+paged*8);
        for(unsigned policy=0;policy<4;++policy) {
            uint32_t type=(paged?1:0x200)|((policy&1)?8:0)|((policy&2)?0x10:0);
            void *p=0;caught=caught_flags=0;
            __try {p=ExAllocatePoolWithQuotaTag(type,0x30,TAG);}
            __except(filter(_exception_info())) { }
            int raises=!(policy&1);
            int ok=!p&&caught==(raises?0xc0000044:0)&&caught_flags==(unsigned)raises&&
                   word(parent,0x470+paged*8)==usage&&word(parent,0x480+paged*8)==peak&&
                   word(block,paged*0x80)==UINT64_MAX&&word(block,paged*0x80+8)==UINT64_MAX;
            DbgPrintEx(0,0,"W134 denial type=%x caught=%08x flags=%u unchanged=%u\n",type,caught,caught_flags,ok);
            release(p);
            if(!ok){PsReturnPoolQuota(parent,paged,fill);return 0xc1340020;}
        }
        void *large=ExAllocatePoolWithQuotaTag(paged?9:0x208,0xfe1,TAG);
        int ok=valid(large)&&word(parent,0x470+paged*8)==usage&&word(block,paged*0x80)==UINT64_MAX;
        release(large);PsReturnPoolQuota(parent,paged,fill);
        if(!ok)return 0xc1340021;
    }
    DbgPrintEx(0,0,"W134 denial cases=8 large_exempt_at_limit=2 usage=0,0\n");
    return 0;
}
#define CHILDREN 4
struct child {uint8_t *process;void *nonpaged,*paged;unsigned phase;status_t status;};
static struct child children[CHILDREN];
static unsigned child_count,child_target,rounds;
static void notify(uintptr_t creator,uintptr_t id,uint8_t create)
{
    (void)creator;
    if(!create||id!=PsGetCurrentProcessId())return;
    unsigned i=__atomic_fetch_add(&child_count,1,__ATOMIC_RELAXED);
    if(i>=child_target)return;
    struct child *s=&children[i];s->process=PsGetCurrentProcess();ObfReferenceObject(s->process);
    for(unsigned round=0;round<rounds;++round) {
        void *n=ExAllocatePoolWithQuotaTag(0x208,0x400,TAG);
        void *p=ExAllocatePoolWithQuotaTag(9,0x800,TAG);
        if(!valid(n)||!valid(p)||word(s->process,0x470)!=0x440||word(s->process,0x478)!=0x880)s->status=0xc1340030;
        release(n);release(p);
        if(word(s->process,0x470)||word(s->process,0x478))s->status=0xc1340031;
        if(s->status)break;
        KeDelayExecutionThread(0,0,&tick);
    }
    s->nonpaged=ExAllocatePoolWithQuotaTag(0x208,0x400,TAG);s->paged=ExAllocatePoolWithQuotaTag(9,0x800,TAG);
    if(!valid(s->nonpaged)||!valid(s->paged)||word(s->process,0x470)!=0x440||word(s->process,0x478)!=0x880)s->status=0xc1340032;
    __atomic_store_n(&s->phase,2,__ATOMIC_RELEASE);
}
static int all_ready(void)
{
    for(unsigned wait=0;wait<1500;++wait) {
        unsigned n=0;for(unsigned i=0;i<child_target;++i)n+=__atomic_load_n(&children[i].phase,__ATOMIC_ACQUIRE)==2;
        if(n==child_target)return 1;KeDelayExecutionThread(0,0,&tick);
    }
    return 0;
}
static void unload(void *driver) {(void)driver;}
static void (*volatile anchor)(void *)=unload;
static status_t run(void *driver,unsigned number,unsigned iterations,int cleanup)
{
    status_t status=0;int registered=0;
    *(void (**)(void *))((uint8_t *)driver+0x68)=anchor;
    parent=PsGetCurrentProcess();block=(void *)(uintptr_t)word(parent,0x568);
    if(!block||PsIsSystemProcess(parent)||word(block,0)||word(block,0x80))return 0xc1340040;
    status=geometry();if(status)return status;
    status=denial();if(status)return status;
    uint32_t references=count(0x200),processes=count(0x204);
    child_target=number;rounds=iterations;
    status=PsSetCreateProcessNotifyRoutine(notify,0);if(status)return status;registered=1;
    DbgPrintEx(0,0,"W134 ready children=%u rounds=%u cleanup=%u\n",number,iterations,cleanup);
    if(!all_ready()){status=0xc1340041;goto done;}
    for(unsigned i=0;i<number;++i)if(children[i].status){status=children[i].status;goto done;}
    if(word(block,0)!=number*0x440||word(block,0x80)!=number*0x880||count(0x200)!=references+number||count(0x204)!=processes+number){status=0xc1340042;goto done;}
    DbgPrintEx(0,0,"W134 held children=%u nonpaged=%llx paged=%llx cache=0\n",number,word(block,0),word(block,0x80));
    for(unsigned i=0;i<1500&&count(0x204)!=processes;++i)KeDelayExecutionThread(0,0,&tick);
    if(count(0x204)!=processes||count(0x200)!=references+number||word(block,0)!=number*0x440||word(block,0x80)!=number*0x880){status=0xc1340043;goto done;}
    for(unsigned i=0;i<number;++i)if(word(children[i].process,0x470)!=0x440||word(children[i].process,0x478)!=0x880||word(children[i].process,0x818)){status=0xc1340044;goto done;}
    DbgPrintEx(0,0,"W134 exited children=%u charges=retained processes=baseline\n",number);
done:
    if(registered&&PsSetCreateProcessNotifyRoutine(notify,1)&&!status)status=0xc1340045;
    for(unsigned i=0;i<number;++i) {
        struct child *s=&children[i];if(!s->process)continue;
        if(!cleanup||status) {
            release(s->nonpaged);release(s->paged);
            if(word(s->process,0x470)||word(s->process,0x478))status=0xc1340046;
        }
        ObfDereferenceObject(s->process);
    }
    if(!cleanup||status) {
        for(unsigned i=0;i<1500&&count(0x200)!=references;++i)KeDelayExecutionThread(0,0,&tick);
        if(count(0x200)!=references||word(block,0)||word(block,0x80))status=0xc1340047;
        DbgPrintEx(0,0,"W134 complete status=%08x children=%u usage=%llx,%llx references=%u processes=%u\n",status,number,word(block,0),word(block,0x80),count(0x200),count(0x204));
    } else {
        if(count(0x200)!=references+number||word(block,0)!=number*0x440||word(block,0x80)!=number*0x880)status=0xc1340048;
        DbgPrintEx(0,0,"W134 cleanup status=%08x pool_only_owners=%u nonpaged=%llx paged=%llx\n",status,number,word(block,0),word(block,0x80));
    }
    return status;
}
status_t DriverEntry(void *d,void *r){(void)r;return run(d,1,0,0);}
status_t ConcurrentEntry(void *d,void *r){(void)r;return run(d,4,128,0);}
status_t CleanupEntry(void *d,void *r){(void)r;return run(d,1,0,1);}
