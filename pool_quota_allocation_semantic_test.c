// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t status_t;
extern void *ExAllocatePoolWithQuotaTag(uint32_t,uintptr_t,uint32_t);
extern void ExFreePoolWithTag(void *,uint32_t);
extern void *PsGetCurrentProcess(void);
extern uint8_t KfRaiseIrql(uint8_t);
extern void KeLowerIrql(uint8_t);
extern uint8_t KeGetCurrentIrql(void);
extern uint32_t DbgPrintEx(uint32_t,uint32_t,const char *,...);
struct record {uint32_t code,flags;void *nested,*address;uint32_t count,pad;uint64_t args[15];};
struct pointers {struct record *record;void *context;};
static uint32_t caught,exception_flags;
static long filter(struct pointers *p)
{
    caught=p->record->code;exception_flags=p->record->flags;return 1;
}
static uint64_t word(void *p,unsigned off)
{
    return __atomic_load_n((uint64_t *)((uint8_t *)p+off),__ATOMIC_ACQUIRE);
}
static uint64_t flags(void)
{
    uint64_t value;__asm__ volatile("pushfq; popq %0":"=r"(value));return value;
}
static void unload(void *driver) {(void)driver;}
static void (*volatile anchor)(void *)=unload;
status_t DriverEntry(void *driver,void *registry)
{
    static const uint32_t types[]={0x200,0x208,0x210,0x218,1,9,0x11,0x19};
    static const uintptr_t sizes[]={0,1,15,16,17,0x200,0xfe0,0xfe1,0x1000,0x1001,0x10000};
    void *process=PsGetCurrentProcess();
    uint64_t nonpaged=word(process,0x470),paged=word(process,0x478);
    unsigned failures=0;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver+0x68)=anchor;
    for (unsigned i=0;i<sizeof(types)/sizeof(types[0]);++i) {
        void *allocation=0;
        int expect_raise=!(types[i]&8)||(types[i]&0x10);
        caught=exception_flags=0;
        __try {allocation=ExAllocatePoolWithQuotaTag(types[i],UINTPTR_MAX,0x33315751);}
        __except(filter(_exception_info())) { }
        if (expect_raise ? caught!=0xc000009a||exception_flags!=1 : caught||allocation)
            failures|=1;
        DbgPrintEx(0,0,"W133 failure type=%x pointer=%llx caught=%08x flags=%x expected_raise=%u\n",
                   types[i],(uintptr_t)allocation,caught,exception_flags,expect_raise);
        if ((uintptr_t)allocation>=0xffff800000000000ULL)
            ExFreePoolWithTag(allocation,0x33315751);
        if (word(process,0x470)!=nonpaged||word(process,0x478)!=paged)
            failures|=2;
    }
    for (unsigned type_index=0;type_index<2;++type_index)
        for (unsigned i=0;i<sizeof(sizes)/sizeof(sizes[0]);++i) {
            uintptr_t size=sizes[i];
            uint32_t type=type_index?9:0x208;
            void *allocation=ExAllocatePoolWithQuotaTag(type,size,0x33315751);
            if ((uintptr_t)allocation<0xffff800000000000ULL) {
                failures|=4;continue;
            }
            ((volatile uint8_t *)allocation)[0]=0xa5;
            ((volatile uint8_t *)allocation)[size?size-1:0]=0x5a;
            if (((volatile uint8_t *)allocation)[size?size-1:0]!=0x5a)
                failures|=8;
            ExFreePoolWithTag(allocation,0x33315751);
        }
    for (uint8_t level=0;level<=2;++level) {
        uint8_t previous=KfRaiseIrql(level);
        uint64_t interrupt=flags()&0x200;
        void *allocation=ExAllocatePoolWithQuotaTag(0x208,0x100,0x33315751);
        if ((uintptr_t)allocation<0xffff800000000000ULL)failures|=16;
        else {
            ((volatile uint8_t *)allocation)[0xff]=0x5a;
            ExFreePoolWithTag(allocation,0x33315751);
        }
        if (KeGetCurrentIrql()!=level || (flags()&0x200)!=interrupt)failures|=32;
        KeLowerIrql(previous);
        DbgPrintEx(0,0,"W133 allocation irql=%u state=preserved\n",level);
    }
    if (word(process,0x470)!=nonpaged||word(process,0x478)!=paged)failures|=64;
    DbgPrintEx(0,0,"W133 policy failures=%x normal_cases=22 irql_cases=3\n",failures);
    return failures?0xc1330000|failures:0;
}
