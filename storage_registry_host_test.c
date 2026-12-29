// SPDX-License-Identifier: GPL-2.0
/* Exercise the fixture's cleanup and status decisions with injected
 * responses. This harness does not execute the kernel Registry. */
#include <assert.h>
#include <stdio.h>
#include "storage_irp_semantic_test.c"
static unsigned opens,live,exists,present,fail_at,call;
static uint32_t stored;
static int fail(void) {return ++call==fail_at;}
static int valid(uintptr_t h) {return h && h<=2 && (live & (1U<<h));}
status ZwCreateKey(uintptr_t *out,uint32_t access,const struct attributes *oa,
                   uint32_t title,const struct string *cls,uint32_t opts,uint32_t *disp)
{
    assert(disp && oa && oa->length==48 && !title && !cls && !opts);
    assert(access==(opens?1:0xf003f));
    if (fail()) return 0xc0000022;
    *out=++opens;
    live|=1U<<*out;
    *disp=exists?2:1;
    status result=exists?0x40000000:0;
    exists=1;
    if (fail_at==100 && opens==1) *disp=3;
    if (fail_at==101 && opens==2) *disp=1;
    return result;
}
status ZwClose(uintptr_t h)
{
    assert(valid(h));
    live&=~(1U<<h);
    return fail()?0xc0000008:0;
}
status RtlWriteRegistryValue(uint32_t relative,const uint16_t *path,const uint16_t *name,
                             uint32_t type,const void *data,uint32_t length)
{
    assert(name && path && type==4 && length==4);
    if (relative) assert(valid((uintptr_t)path));
    if (fail()) return 0xc0000022;
    stored=*(const uint32_t *)data;
    present=1;
    return 0;
}
status RtlDeleteRegistryValue(uint32_t relative,const uint16_t *path,const uint16_t *name)
{
    assert(name && path);
    if (fail()) return 0xc0000022;
    if (relative && !valid((uintptr_t)path)) return 0xc0000008;
    if (!present) return 0xc0000034;
    present=0;
    return 0;
}
status ZwQueryValueKey(uintptr_t h,const struct string *name,uint32_t cls,void *data,
                       uint32_t length,uint32_t *size)
{
    uint32_t *v=data;
    assert(valid(h) && name && cls==2 && length==16);
    if (fail()) return 0xc0000022;
    if (!present) return 0xc0000034;
    *size=16;
    v[1]=4;v[2]=4;v[3]=stored;
    return 0;
}
static status cycle(unsigned fault)
{
    opens=call=0;
    fail_at=fault;
    status result=registry_cycle(u"Key",6,u"Scratch");
    assert(!live);
    return result;
}
int main(void)
{
    assert(!cycle(0) && exists && !present);
    assert(!cycle(0) && exists && !present);
    unsigned n=call;
    for (unsigned i=1;i<=n;++i)
        assert(cycle(i));
    assert(cycle(100) && cycle(101));
    printf("registry fixture create and repeat PASS, %u injected failures, zero live handles\n",n+2);
}
