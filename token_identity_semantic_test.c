// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uintptr_t handle_t;
typedef uint32_t status_t;
#define SELF ((handle_t)-2)
#define INVALID ((handle_t)0x12345678)
#define KERNEL 0x200U
#define NO_TOKEN 0xc000007cU
#define BAD_LEVEL 0xc00000a5U
#define BAD_HANDLE 0xc0000008U
struct qos {
    uint32_t length, level;
    uint8_t tracking, effective, reserved[2];
};
struct attrs {
    uint32_t length, pad;
    uintptr_t root, name;
    uint32_t attributes, reserved;
    const void *sd;
    const struct qos *qos;
};
struct user {
    uintptr_t sid;
    uint32_t attr, pad, data[3], guard;
};
_Static_assert(sizeof(struct qos) == 12 && sizeof(struct attrs) == 48, "native ABI");
extern status_t ZwOpenProcessTokenEx(handle_t,uint32_t,uint32_t,handle_t *);
extern status_t ZwDuplicateToken(handle_t,uint32_t,const struct attrs *,uint8_t,uint32_t,handle_t *);
extern status_t ZwImpersonateAnonymousToken(handle_t);
extern status_t ZwSetInformationThread(handle_t,uint32_t,const void *,uint32_t);
extern status_t ZwOpenThreadTokenEx(handle_t,uint32_t,uint8_t,uint32_t,handle_t *);
extern status_t ZwQueryInformationToken(handle_t,uint32_t,void *,uint32_t,uint32_t *);
extern status_t ZwClose(handle_t);
extern status_t PsCreateSystemThread(handle_t *,uint32_t,const void *,handle_t,void *,void (*)(void *),void *);
extern void PsTerminateSystemThread(status_t);
extern status_t ZwWaitForSingleObject(handle_t,uint8_t,const int64_t *);
extern status_t KeDelayExecutionThread(uint8_t,uint8_t,const int64_t *);
extern void *KeGetCurrentThread(void);
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;
static const struct qos identify = {12,1,0,0,{0,0}};
static const struct qos impersonate = {12,2,0,0,{0,0}};
static const struct attrs low = {48,0,0,0,KERNEL,0,0,&identify};
static const struct attrs normal = {48,0,0,0,KERNEL,0,0,&impersonate};
static const struct attrs forced = {48,0,0,0,KERNEL | 0x400,0,0,&impersonate};
static const int64_t pause_time = -10000;
static status_t set_token(handle_t thread, handle_t token)
{
    return ZwSetInformationThread(thread,5,&token,sizeof(token));
}

static int identity(handle_t t, uint32_t rid, uint32_t level)
{
    struct user u;
    uint32_t n, value;
    u.guard = 0xaabbccdd;
    if (ZwQueryInformationToken(t,8,&value,4,&n) || value != 2 || n != 4 ||
        ZwQueryInformationToken(t,9,&value,4,&n) || value != level || n != 4 ||
        ZwQueryInformationToken(t,1,&u,28,&n) || n != 28 ||
        u.sid != (uintptr_t)u.data || u.data[0] != 0x101 ||
        u.data[1] != 0x05000000 || u.guard != 0xaabbccdd)
        return 0;
    return rid ? u.data[2] == rid : (u.data[2] == 18 || u.data[2] == 7);
}

static unsigned ready, stop, observed;
static status_t child;
static void reader(void *arg)
{
    (void)arg;
    child = 0;
    __atomic_store_n(&ready,1,__ATOMIC_RELEASE);
    for (unsigned i = 0; i < 10000 && !__atomic_load_n(&stop,__ATOMIC_ACQUIRE); ++i) {
        handle_t opened = 0;
        status_t s = ZwOpenThreadTokenEx(SELF,8,1,KERNEL,&opened);
        if (s == NO_TOKEN) {
            KeDelayExecutionThread(0,0,&pause_time);
            continue;
        }
        if (s) {
            child = 0xc0070030;
            break;
        }
        int ok = identity(opened,0,2);
        if (ZwClose(opened) || !ok) {
            child = 0xc0070031;
            break;
        }
        __atomic_add_fetch(&observed,1,__ATOMIC_RELEASE);
        if (!(i % 16))
            KeDelayExecutionThread(0,0,&pause_time);
    }
    /* Leave a live identity for thread rundown. */
    if (ZwImpersonateAnonymousToken(SELF) && !child)
        child = 0xc0070032;
    PsTerminateSystemThread(0);
}

static status_t race(handle_t token)
{
    handle_t thread = 0;
    status_t result = 0;
    ready = stop = observed = 0;
    if (PsCreateSystemThread(&thread,0x100980,0,0,0,reader,0))
        return 0xc0070020;
    for (unsigned i = 0; i < 1000 && !__atomic_load_n(&ready,__ATOMIC_ACQUIRE); ++i)
        KeDelayExecutionThread(0,0,&pause_time);
    if (!__atomic_load_n(&ready,__ATOMIC_ACQUIRE))
        result = 0xc0070021;
    for (unsigned i = 0; !result && i < 64; ++i) {
        if (set_token(thread,token) || ZwImpersonateAnonymousToken(thread))
            result = 0xc0070022;
        if (!(i % 4))
            KeDelayExecutionThread(0,0,&pause_time);
        if (set_token(thread,0))
            result = 0xc0070023;
    }
    __atomic_store_n(&stop,1,__ATOMIC_RELEASE);
    if (ZwWaitForSingleObject(thread,0,0) || ZwClose(thread))
        return 0xc0070024;
    if (result || child)
        return result ? result : child;
    return observed ? 0 : 0xc0070025;
}

status_t DriverEntry(void *driver, void *registry)
{
    handle_t primary = 0, copy = 0, limited = 0, saved = 0, anon = 0;
    handle_t temp = 0, query = 0;
    status_t s = 0;
    unsigned char *body = KeGetCurrentThread();
    (void)registry;
    *(void **)((unsigned char *)driver + 0x68) = (void *)anchor;
#define CHECK(expr,code) do { if (!(expr)) { s = 0xc0070000U + (code); goto done; } } while (0)
    CHECK(ZwOpenThreadTokenEx(SELF,8,1,KERNEL,&temp) == NO_TOKEN,1);
    CHECK(!ZwOpenProcessTokenEx((handle_t)-1,0x0e,KERNEL,&primary),2);
    CHECK(!ZwOpenProcessTokenEx((handle_t)-1,8,KERNEL,&query),3);
    CHECK(ZwDuplicateToken(query,8,&forced,0,2,&temp) == 0xc0000022 && !temp,4);
    CHECK(ZwDuplicateToken(INVALID,8,&normal,0,2,&temp) == BAD_HANDLE && !temp,5);
    CHECK(ZwDuplicateToken(primary,8,&normal,0,3,&temp) == 0xc000000d && !temp,6);
    CHECK(!ZwDuplicateToken(primary,0x0e,&normal,0,2,&copy) && identity(copy,18,2),7);
    CHECK(!ZwDuplicateToken(copy,0,&low,1,2,&limited) && identity(limited,18,1),8);
    CHECK(ZwDuplicateToken(limited,8,&normal,0,2,&temp) == BAD_LEVEL && !temp,9);
    CHECK(ZwDuplicateToken(limited,8,&low,0,1,&temp) == BAD_LEVEL && !temp,10);
    CHECK(!set_token(SELF,copy) && (*(volatile uint32_t *)(body+0x510) & 8) &&
          (*(volatile uintptr_t *)(body+0x4a8) & 3) == 2,11);
    CHECK(set_token(SELF,primary) == 0xc00000a8 && set_token(SELF,INVALID) == BAD_HANDLE,12);
    CHECK(set_token(INVALID,copy) == BAD_HANDLE &&
          ZwImpersonateAnonymousToken(INVALID) == BAD_HANDLE,13);
    CHECK(ZwSetInformationThread(SELF,5,&copy,4) == 0xc0000004,14);
    CHECK(!ZwClose(copy),15);
    copy = 0;
    CHECK(!ZwOpenThreadTokenEx(SELF,0x0e,1,KERNEL,&saved) && identity(saved,18,2),16);
    CHECK(!ZwImpersonateAnonymousToken(SELF) &&
          !ZwOpenThreadTokenEx(SELF,8,1,KERNEL,&anon) && identity(anon,7,2),17);
    CHECK(!set_token(SELF,saved) && identity(anon,7,2),18);
    CHECK(!ZwOpenThreadTokenEx(SELF,8,1,KERNEL,&temp) && identity(temp,18,2),19);
    CHECK(!ZwClose(temp),20);
    temp = 0;
    CHECK(!set_token(SELF,0) && !(*(volatile uint32_t *)(body+0x510) & 8) &&
          ZwOpenThreadTokenEx(SELF,8,1,KERNEL,&temp) == NO_TOKEN,21);
    s = race(saved);
done:
    if (set_token(SELF,0) && !s)
        s = 0xc0070040;
    handle_t handles[] = {primary,copy,limited,saved,anon,temp,query};
    for (unsigned i = 0; i < sizeof(handles)/sizeof(*handles); ++i)
        if (handles[i] && ZwClose(handles[i]) && !s)
            s = 0xc0070041;
    return s;
}
