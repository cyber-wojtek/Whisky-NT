// SPDX-License-Identifier: GPL-2.0
/* The same manager as the module, with pthread locks and instrumented
 * native object references. No driver or production pagefile is involved. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define WHISKY_NT_OBJECT_FILE 8
#define WHISKY_NT_OBJECT_PROCESS 17
struct whisky_nt_object {
    int type;
    void *native_body;
    bool file_create_succeeded, file_cleanup_complete;
    atomic_uint refs;
    void *slot;
};
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int held;
static atomic_uint allocations;
static int fail_alloc,fail_copy,block_copy;
static pthread_barrier_t pinned,release;
static unsigned long whisky_storage_lock(void)
{
    assert(!held && !pthread_mutex_lock(&mutex));
    held=1;
    return 1;
}
static void whisky_storage_unlock(unsigned long flags)
{
    assert(held && flags==1);
    held=0;
    assert(!pthread_mutex_unlock(&mutex));
}
static void *whisky_storage_alloc(size_t size)
{
    assert(!held);
    if (fail_alloc)
        return NULL;
    void *p=calloc(1,size);
    assert(p);
    allocations++;
    return p;
}
static void whisky_storage_free(void *p)
{
    assert(!held && p && allocations);
    allocations--;
    free(p);
}
static void whisky_storage_put(struct whisky_nt_object *object)
{
    assert(!held && atomic_fetch_sub(&object->refs,1));
}
static void whisky_storage_set_process_slot(struct whisky_nt_object *object,void *node)
{
    assert(held);
    object->slot=node;
}
static int whisky_storage_copy(void *dest,const void *source,size_t n)
{
    assert(!held);
    if (n>4 && block_copy) {
        pthread_barrier_wait(&pinned);
        pthread_barrier_wait(&release);
    }
    if (fail_copy && n>4)
        return -EFAULT;
    memcpy(dest,source,n);
    return 0;
}
#include "whisky_nt_storage_manager.h"
static int page(struct whisky_nt_object *p,u64 *id)
{
    ++p->refs;
    int status=whisky_storage_page_attach(p,id);
    if (status)
        whisky_storage_put(p);
    return status;
}
static int attach(struct whisky_nt_object *p,u64 parent,u64 *id)
{
    ++p->refs;
    int status=whisky_account_attach(p,parent,id);
    if (status)
        whisky_storage_put(p);
    return status;
}
static void *complete(void *arg)
{
    struct whisky_disk_record record={1,3,8193,0,120,135};
    assert(!whisky_storage_record(*(u64 *)arg,&record,8192));
    return NULL;
}
static _Atomic bool stop;
static _Atomic unsigned observed;
static void *observe(void *arg)
{
    while (!stop)
        if (whisky_storage_page_contains(arg))
            ++observed;
    return NULL;
}
int main(void)
{
    struct whisky_nt_object a={.type=17,.native_body=&a,.refs=1};
    struct whisky_nt_object b={.type=17,.native_body=&b,.refs=1};
    struct whisky_nt_object f={.type=8,.native_body=&f,.refs=1};
    struct whisky_disk_record begin={1,0x103,0,0,0,100};
    struct whisky_disk_totals r,w;
    u64 root=0,id=0,old=0,cookie=0;
    pthread_t thread;
    assert(attach(&f,0,&id)==-EINVAL && page(&a,&cookie)==-EINVAL);
    assert(page(&f,&cookie)==-EINVAL);
    f.file_create_succeeded=true;
    f.file_cleanup_complete=true;
    assert(page(&f,&cookie)==-EINVAL && f.refs==1);
    f.file_cleanup_complete=false;
    assert(page(&f,NULL)==-EINVAL && f.refs==1);
    assert(attach(&a,0,NULL)==-EINVAL && a.refs==1);
    fail_alloc=1;
    assert(attach(&a,0,&id)==-ENOMEM && page(&f,&cookie)==-ENOMEM);
    fail_alloc=0;
    assert(!id && !cookie && !allocations && a.refs==1 && f.refs==1);
    assert(!attach(&a,0,&root) && root && a.slot);
    assert(attach(&a,0,&id)==-EEXIST && !id);
    assert(attach(&b,root+1,&id)==-ENOENT && !b.slot && b.refs==1);
    assert(!attach(&b,root,&id) && whisky_storage_process_id(&b)==id);
    assert(whisky_storage_record(0,NULL,8192)==0xc0000005);
    begin.version=0;
    assert(whisky_storage_record(0,&begin,8192)==0xc0000059);
    begin.version=1;
    fail_copy=1;
    assert(whisky_storage_record(id,&begin,8192)==0xc0000005);
    fail_copy=0;
    assert(!whisky_storage_record(id,&begin,8192));
    assert(!whisky_account_snapshot(root,&r,&w) && r.outstanding==1);
    assert(!pthread_barrier_init(&pinned,NULL,2));
    assert(!pthread_barrier_init(&release,NULL,2));
    block_copy=1;
    assert(!pthread_create(&thread,NULL,complete,&id));
    pthread_barrier_wait(&pinned);
    assert(!whisky_account_detach(&b,0) && !b.slot && b.refs==1);
    assert(whisky_account_detach(NULL,id)==-ENOENT);
    assert(whisky_storage_record(id,&begin,8192)==0xc0000008);
    assert(whisky_account_snapshot(id,&r,&w)==-ENOENT);
    assert(!attach(&b,root,&old) && old!=id);
    pthread_barrier_wait(&release);
    assert(!pthread_join(thread,NULL));
    block_copy=0;
    assert(!whisky_account_snapshot(root,&r,&w) && !r.outstanding &&
           r.bytes==8193 && r.units==2 && r.service_time==15 && r.queue_time==20);
    assert(!whisky_account_snapshot(old,&r,&w) && !r.bytes);
    assert(!whisky_account_detach(NULL,root) && !a.slot && a.refs==1);
    assert(!whisky_storage_record(old,&begin,8192));
    assert(!whisky_account_detach(NULL,old) && !allocations);
    assert(!page(&f,&cookie) && f.refs==2 && whisky_storage_page_contains(&f));
    assert(page(&f,&old)==-EEXIST && f.refs==2);
    /* Bounded wait so a broken query fails instead of hanging the suite. */
    assert(!pthread_create(&thread,NULL,observe,&f));
    for (unsigned i=0; !observed && i<1000000; ++i)
        sched_yield();
    assert(observed);
    for (unsigned i=0;i<1000;i++) {
        old=cookie;
        assert(!whisky_storage_page_detach(old) && !whisky_storage_page_contains(&f));
        assert(!page(&f,&cookie) && old!=cookie);
        assert(whisky_storage_page_detach(old)==-ENOENT);
    }
    stop=true;
    assert(!pthread_join(thread,NULL));
    assert(!attach(&a,0,&root));
    assert(!attach(&b,root,&id));
    assert(whisky_storage_record(id,&begin,0)==0xc000000d);
    assert(!whisky_account_snapshot(root,&r,&w) && !r.outstanding);
    assert(!whisky_account_snapshot(id,&r,&w) && !r.outstanding);
    whisky_storage_rundown();
    whisky_storage_rundown();
    assert(!allocations && a.refs==1 && b.refs==1 && f.refs==1);
    assert(!whisky_storage_page_contains(&f) && !whisky_storage_process_id(&a));
    assert(page(&f,&cookie)==-ESHUTDOWN && attach(&a,0,&root)==-ESHUTDOWN);
    assert(!allocations && a.refs==1 && f.refs==1);
    pthread_barrier_destroy(&release);
    pthread_barrier_destroy(&pinned);
    puts("storage manager PASS pinned update, parent, stale IDs, failures, 1000 file cycles, zero leaks");
}
