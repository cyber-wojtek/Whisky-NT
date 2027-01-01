// SPDX-License-Identifier: GPL-2.0
/* Deterministic unit tests for manager transitions. These are not
 * production sources of pagefiles or process accounting contexts. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
typedef uint32_t u32;
typedef uint64_t u64;
#define WHISKY_NT_OBJECT_FILE 1
struct whisky_nt_object { int type; void *native_body; atomic_uint refs; };
#include "whisky_nt_storage_ownership.h"

static pthread_mutex_t gate=PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t pinned, removed;
static struct whisky_account_table accounts;
static struct whisky_account_node *retired;

static void *worker(void *arg)
{
    pthread_mutex_lock(&gate);
    struct whisky_account_node *leaf=whisky_pin_account_locked(&accounts,*(u64 *)arg);
    assert(leaf);
    pthread_mutex_unlock(&gate);
    pthread_barrier_wait(&pinned);
    pthread_barrier_wait(&removed);
    pthread_mutex_lock(&gate);
    assert(!leaf->published && leaf->references==1 && leaf->parent);
    assert(leaf->counters.reads.bytes==8193);
    whisky_put_account_locked(leaf,&retired);
    pthread_mutex_unlock(&gate);
    return NULL;
}
int main(void)
{
    int first,second;
    struct whisky_nt_object a={1,&first,1}, b={1,&second,1};
    struct whisky_paging_binding *head=NULL, slot={0}, other={0};
    assert(!whisky_paging_contains_locked(head,&first));
    atomic_fetch_add(&a.refs,1);
    assert(whisky_paging_publish_locked(&head,&slot,&a));
    assert(!whisky_paging_publish_locked(&head,&other,&a));
    atomic_fetch_sub(&a.refs,1);
    assert(whisky_paging_contains_locked(head,&first) && !whisky_paging_contains_locked(head,&second));
    assert(whisky_paging_publish_locked(&head,&other,&b));
    struct whisky_nt_object *r=whisky_paging_remove_locked(&head,&slot);
    assert(r==&a && atomic_fetch_sub(&r->refs,1)==1);
    assert(!whisky_paging_remove_locked(&head,&slot));
    assert(!whisky_paging_contains_locked(head,&first) && whisky_paging_contains_locked(head,&second));
    assert(whisky_paging_remove_locked(&head,&other)==&b && !head);
    assert(atomic_fetch_sub(&b.refs,1)==1);
    struct whisky_account_node root={0}, leaf={0}, stranger={0};
    assert(!whisky_publish_account_locked(&accounts,&leaf,&stranger));
    assert(whisky_publish_account_locked(&accounts,&root,NULL));
    assert(!whisky_publish_account_locked(&accounts,&root,NULL));
    accounts.sequence=UINT64_MAX;
    assert(whisky_publish_account_locked(&accounts,&leaf,&root));
    assert(leaf.id && root.id && leaf.id!=root.id);
    struct whisky_disk_record begin={1,0x103,0,0,0,100};
    struct whisky_disk_record end={1,3,8193,0,110,160};
    struct whisky_disk_record invalid={2,3,0,0,0,0};
    assert(whisky_record_account_locked(&accounts,0,&invalid,8192)==0xc0000059);
    assert(whisky_record_account_locked(&accounts,0,&begin,8192)==0xc0000008);
    assert(!whisky_record_account_locked(&accounts,leaf.id,&begin,8192));
    assert(!whisky_record_account_locked(&accounts,leaf.id,&end,8192));
    assert(!root.counters.outstanding && !root.counters.reads.outstanding);
    assert(root.counters.reads.queue_time==10 && root.counters.reads.service_time==50);
    assert(root.counters.reads.bytes==8193 && root.counters.reads.units==2);
    struct whisky_disk_record rec={1,0x904,0,0,0,200};
    assert(!whisky_record_account_locked(&accounts,leaf.id,&rec,8192));
    assert(leaf.counters.outstanding==1 && !root.counters.outstanding);
    rec.flags=0x804;
    rec.start=215;
    rec.finish=240;
    assert(!whisky_record_account_locked(&accounts,leaf.id,&rec,8192));
    assert(leaf.counters.writes.queue_time==15 && !root.counters.writes.queue_time);
    rec.flags=5;
    assert(whisky_record_account_locked(&accounts,leaf.id,&rec,8192)==0xc00000bb);
    pthread_t thread;
    assert(!pthread_barrier_init(&pinned,NULL,2));
    assert(!pthread_barrier_init(&removed,NULL,2));
    assert(!pthread_create(&thread,NULL,worker,&leaf.id));
    pthread_barrier_wait(&pinned);
    pthread_mutex_lock(&gate);
    assert(whisky_unpublish_account_locked(&accounts,&root,&retired));
    assert(whisky_unpublish_account_locked(&accounts,&leaf,&retired));
    assert(!whisky_unpublish_account_locked(&accounts,&leaf,&retired));
    assert(!whisky_pin_account_locked(&accounts,leaf.id) && !retired);
    assert(whisky_record_account_locked(&accounts,leaf.id,&begin,8192)==0xc0000008);
    pthread_mutex_unlock(&gate);
    pthread_barrier_wait(&removed);
    assert(!pthread_join(thread,NULL));
    assert(!root.references && !leaf.references && !accounts.head);
    assert(retired==&root && root.next==&leaf && !leaf.next);
    pthread_barrier_destroy(&pinned);
    pthread_barrier_destroy(&removed);
    puts("ownership model PASS file identity, removal, retained leaf, parent, read and write counters");
}
