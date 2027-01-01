// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
extern void *ExAllocatePoolWithQuota(uint32_t,uintptr_t);
/* The wide probe deliberately places upper bits in RDX to verify the
 * target's explicit ULONG truncation at the imported ABI boundary. */
extern void *FsRtlAllocatePoolWithQuota(uint32_t,uintptr_t);
extern void *FsRtlAllocatePoolWithQuotaTag(uint32_t,uintptr_t,uint32_t);
extern void ExFreePoolWithTag(void *,uint32_t);
extern void *PsGetCurrentProcess(void);
extern uint32_t PsChargeProcessPoolQuota(void *,uint32_t,uint64_t);
extern void PsReturnPoolQuota(void *,uint32_t,uint64_t);
extern uint8_t KfRaiseIrql(uint8_t);
extern void KeLowerIrql(uint8_t);
extern uint8_t KeGetCurrentIrql(void);
extern uint32_t DbgPrintEx(uint32_t,uint32_t,const char *,...);
#define TAG 0x35315751U
struct record {uint32_t code,flags;void *nested,*address;uint32_t count,pad;uint64_t args[15];};
struct pointers {struct record *record;void *context;};
static uint32_t caught,caught_flags;
static long filter(struct pointers *p){caught=p->record->code;caught_flags=p->record->flags;return 1;}
static uint64_t word(const void *p,unsigned off){return __atomic_load_n((const uint64_t *)((const uint8_t *)p+off),__ATOMIC_ACQUIRE);}
static uint64_t flags(void){uint64_t f;__asm__ volatile("pushfq; popq %0":"=r"(f));return f;}
static uint32_t tag(unsigned kind){return kind==0?0x656e6f4e:kind==1?0x74725346:TAG;}
static void *allocate(unsigned kind,uint32_t type,uintptr_t size)
{
    if(kind==0)return ExAllocatePoolWithQuota(type,size);
    if(kind==1)return FsRtlAllocatePoolWithQuota(type,size);
    return FsRtlAllocatePoolWithQuotaTag(type,size,TAG);
}
static int valid(void *p){return (uintptr_t)p>=0xffff800000000000ULL;}
static void release(unsigned kind,void *p){if(valid(p))ExFreePoolWithTag(p,tag(kind));}
static void unload(void *d){(void)d;}
static void (*volatile anchor)(void *)=unload;
uint32_t DriverEntry(void *driver,void *registry)
{
    static const struct {uintptr_t size;uint16_t charge;} cases[]={{0,0x20},{1,0x20},{17,0x30},{0x400,0x440},{0xfe1,0}};
    uint8_t *process=PsGetCurrentProcess(),*block=(void *)(uintptr_t)word(process,0x568);
    (void)registry;*(void (**)(void *))((uint8_t *)driver+0x68)=anchor;
    if(!block||word(block,0)||word(block,0x80))return 0xc1350001;
    for(unsigned kind=0;kind<3;++kind)for(unsigned paged=0;paged<2;++paged)
        for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);++i) {
            void *p=allocate(kind,paged?9:0x208,cases[i].size);
            if(!valid(p))return 0xc1350002;
            int ok=word(process,0x470+paged*8)==cases[i].charge&&word(block,paged*0x80)==cases[i].charge;
            ((volatile uint8_t *)p)[cases[i].size?cases[i].size-1:0]=0x5a;
            release(kind,p);
            if(!ok||word(process,0x470)||word(process,0x478)||word(block,0)||word(block,0x80))return 0xc1350003;
        }
    for(unsigned kind=1;kind<3;++kind) {
        void *p=allocate(kind,0x208,0x100000011ULL);
        if(!valid(p))return 0xc1350004;
        int ok=word(process,0x470)==0x30&&word(block,0)==0x30;
        ((volatile uint8_t *)p)[16]=0x5a;release(kind,p);
        if(!ok||word(process,0x470)||word(block,0))return 0xc1350005;
    }
    DbgPrintEx(0,0,"W135 normal cases=30 tags=None,Fsrt,custom wide_fsrtl=2 charge=30\n");
    for(unsigned paged=0;paged<2;++paged) {
        if(PsChargeProcessPoolQuota(process,paged,UINT64_MAX))return 0xc1350006;
        for(unsigned kind=0;kind<3;++kind)for(unsigned policy=0;policy<4;++policy) {
            uint32_t type=(paged?1:0x200)|((policy&1)?8:0)|((policy&2)?0x10:0);
            uint32_t expected=(policy&1)?(kind?0xc000009a:0):0xc0000044;
            void *p=0;caught=caught_flags=0;
            __try {p=allocate(kind,type,17);}
            __except(filter(_exception_info())) { }
            int ok=!p&&caught==expected&&caught_flags==(expected?1U:0U)&&word(process,0x470+paged*8)==UINT64_MAX&&word(block,paged*0x80)==UINT64_MAX;
            DbgPrintEx(0,0,"W135 denial kind=%u type=%x caught=%08x flags=%u unchanged=%u\n",kind,type,caught,caught_flags,ok);
            release(kind,p);
            if(!ok){PsReturnPoolQuota(process,paged,UINT64_MAX);return 0xc1350007;}
        }
        PsReturnPoolQuota(process,paged,UINT64_MAX);
    }
    for(unsigned policy=0;policy<4;++policy) {
        uint32_t type=0x200|((policy&1)?8:0)|((policy&2)?0x10:0);
        uint32_t expected=(!(policy&1)||(policy&2))?0xc000009a:0;
        void *p=0;caught=caught_flags=0;
        __try {p=ExAllocatePoolWithQuota(type,UINTPTR_MAX);}
        __except(filter(_exception_info())) { }
        int ok=!p&&caught==expected&&caught_flags==(expected?1U:0U);release(0,p);
        if(!ok)return 0xc1350008;
    }
    for(uint8_t level=0;level<=2;++level) {
        uint8_t old=KfRaiseIrql(level);uint64_t interrupt=flags()&0x200;int ok=1;
        for(unsigned kind=0;kind<3;++kind) {
            void *p=allocate(kind,0x208,17);
            ok=ok&&valid(p)&&word(process,0x470)==0x30;release(kind,p);
        }
        ok=ok&&KeGetCurrentIrql()==level&&(flags()&0x200)==interrupt;
        KeLowerIrql(old);if(!ok)return 0xc1350009;
        DbgPrintEx(0,0,"W135 wrappers irql=%u state=preserved\n",level);
    }
    if(word(process,0x470)||word(process,0x478)||word(block,0)||word(block,0x80))return 0xc135000a;
    DbgPrintEx(0,0,"W135 complete normal=30 wide=2 denial=24 resource=4 usage=0,0\n");
    return 0;
}
