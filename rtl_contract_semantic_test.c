// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>
typedef uint32_t status;
struct link { struct link *next,*prev; };
struct range {
    uint64_t start,end;
    struct link children;
    uint8_t attributes, flags;
    uint16_t internal;
    uint32_t pad;
    struct link links;
};
struct ranges { struct link head; uint32_t flags,count,stamp; };
struct iterator { void *list,*nested,*item; uint32_t stamp; };
_Static_assert(offsetof(struct range,links)==0x28,"range link");
extern status RtlNtStatusToDosError(status);
extern status RtlNtStatusToDosErrorNoTeb(status);
extern status RtlGetFirstRange(struct ranges *,struct iterator *,struct range **);
extern status RtlGetNextRange(struct iterator *,struct range **,uint8_t);
static void unload(void *d) { (void)d; }
static void (*volatile anchor)(void *) = unload;
static void chain(struct link *head, struct link *a, struct link *b)
{
    head->next=a; head->prev=b;
    a->prev=head; a->next=b;
    b->prev=a; b->next=head;
}

static status iteration(void)
{
    struct ranges list;
    struct range parent,first,last,tail,*item;
    struct iterator it;
    list.stamp=13;
    list.count=3;
    list.flags=0;
    parent.internal=1;
    first.internal=last.internal=tail.internal=0;
    chain(&list.head,&parent.links,&tail.links);
    chain(&parent.children,&first.links,&last.links);
    if (RtlGetFirstRange(&list,&it,&item) || item!=&first ||
        it.nested!=&parent.children || it.stamp!=13)
        return 0xc0100001;
    if (RtlGetNextRange(&it,&item,1) || item!=&last ||
        RtlGetNextRange(&it,&item,1) || item!=&tail || it.nested)
        return 0xc0100002;
    if (RtlGetNextRange(&it,&item,0) || item!=&last ||
        RtlGetNextRange(&it,&item,0) || item!=&first ||
        RtlGetNextRange(&it,&item,0)!=0x8000001a || item || it.item || it.nested)
        return 0xc0100003;
    if (RtlGetFirstRange(&list,&it,&item))
        return 0xc0100004;
    list.stamp++;
    if (RtlGetNextRange(&it,&item,1)!=0xc000000d || item!=&first || it.item!=&first)
        return 0xc0100005;
    list.head.next=list.head.prev=&list.head;
    list.count=0;
    if (RtlGetFirstRange(&list,&it,&item)!=0x8000001a || item || it.nested ||
        it.item || it.stamp!=14 || it.list!=&list)
        return 0xc0100006;
    chain(&list.head,&tail.links,&parent.links);
    list.count=3;
    if (RtlGetFirstRange(&list,&it,&item) || item!=&tail ||
        RtlGetNextRange(&it,&item,1) || item!=&first ||
        RtlGetNextRange(&it,&item,1) || item!=&last ||
        RtlGetNextRange(&it,&item,1)!=0x8000001a || item || it.item || it.nested)
        return 0xc0100007;
    return 0;
}
status DriverEntry(void *driver,void *path)
{
    static const struct { status input,expected; } cases[] = {
#ifdef WHISKY_REFERENCE_VECTORS
#include "vectors.inc"
#else
        {0x103,997},{0x102,1460},{0xc0,737},{0x101,739},
        {0xc0000002,1},{0xd0000005,998},{0xc000009a,1450},{0xc0000120,995},
        {0xdeadbeef,317},{0xc0011234,0x1234},{0xc007ffff,0xffff},
        {0xe0123456,0xe0123456},{0x80070000,0},{0x001c0001,0x001f0001}
#endif
    };
    (void)path;
    *(void **)((uint8_t *)driver+0x68)=(void *)anchor;
    status result=iteration();
#ifdef WHISKY_ITERATOR_ONLY
    return result;
#else
    for (unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++) {
        if (RtlNtStatusToDosErrorNoTeb(cases[i].input)!=cases[i].expected)
            return 0xc0110000+i;
        if (RtlNtStatusToDosError(cases[i].input)!=cases[i].expected)
            return 0xc0120000+i;
    }
    return result;
#endif
}
