// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stdarg.h>
extern int32_t DbgSetDebugFilterState(uint32_t,uint32_t,uint8_t);
extern uint32_t DbgPrintEx(uint32_t,uint32_t,const char *,...);
extern uint32_t DbgPrint(const char *,...);
extern uint32_t vDbgPrintEx(uint32_t,uint32_t,const char *,const void *);
static uint32_t vprint(const char *fmt,...)
{
    va_list args;va_start(args,fmt);uint32_t status=vDbgPrintEx(24,11,fmt,args);va_end(args);return status;
}
static void unload(void *driver){(void)driver;}
static void (*volatile anchor)(void *)=unload;
int32_t DriverEntry(void *driver,void *registry)
{
    uint64_t positive=0x1234567800000001ULL,negative=0x1234567880000001ULL;
    uint64_t all=0x12345678ffffffffULL;
    (void)registry;*(void (**)(void *))((uint8_t *)driver+0x68)=anchor;
    if(DbgSetDebugFilterState(24,11,1)||DbgSetDebugFilterState(101,3,1))return 0xc1360001;
    if(DbgPrintEx(24,11,"W136 ex signed=%ld integer=%li unsigned=%lu octal=%lo hex=%lx upper=%lX\n",negative,negative,all,all,all,all)!=1)return 0xc1360002;
    if(DbgPrint("W136 dbg signed=%ld integer=%li unsigned=%lu octal=%lo hex=%lx upper=%lX\n",negative,negative,all,all,all,all)!=1)return 0xc1360003;
    if(vprint("W136 va signed=%ld integer=%li unsigned=%lu octal=%lo hex=%lx upper=%lX\n",negative,negative,all,all,all,all)!=1)return 0xc1360004;
    if(vprint("W136 width [%+014ld][%#014lx][%-12lu][%.*ld][%*.*lx]\n",negative,all,positive,10,positive,14,10,all)!=1)return 0xc1360005;
    if(vprint("W136 adjacent long=%ld int=%d i32=%I32d i64=%I64x ll=%llx short=%hd byte=%hhd size=%zu\n",negative,(int32_t)negative,negative,positive,positive,negative,all,(uintptr_t)positive)!=1)return 0xc1360006;
    DbgPrintEx(24,11,"W136 complete entrypoints=3 conversions=6\n");return 0;
}
