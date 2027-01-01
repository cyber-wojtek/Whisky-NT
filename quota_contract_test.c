/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>
#include "whisky_nt_quota_contract.h"

struct process {
    u8 prefix[0x470];
    u64 usage[2], peak[2];
    u8 suffix[0x40];
};
typedef u32 (__attribute__((ms_abi)) *charge_fn)(void *, void *, u32, u64);
typedef void (__attribute__((ms_abi)) *return_fn)(void *, void *, u32, u64);
typedef u8 (__attribute__((ms_abi)) *init_fn)(u32);
static charge_fn target_charge;
static return_fn target_return;
static struct whisky_nt_pool_quota_block *target_default;
static u64 calls, charged, rejected, returned;
static u64 spill_calls, spills, default_calls;
static u64 exhausted_calls;
static u64 credit_calls, credit_handoffs;
static sigjmp_buf credit_boundary;
static volatile sig_atomic_t expect_credit;
static uintptr_t excess_entry;
static u64 *target_thresholds;
static volatile u64 credit_arguments[4];
static u64 retirement_calls, retirement_handoffs, retirement_cleanups, retirement_retained;
static sigjmp_buf retirement_boundary;
static volatile sig_atomic_t expect_retirement, retirement_event;
static uintptr_t cleanup_entry;
static volatile u64 retirement_arguments[4];
static void (__attribute__((ms_abi)) *target_retire)(void *);
static sigjmp_buf exhausted_boundary;
static volatile sig_atomic_t expect_exhausted;
static uintptr_t bugcheck_entry;
static volatile u64 bugcheck_arguments[5];
/* Static storage survives the signal recovery without indeterminate automatic
 * objects after siglongjmp. The original routine mutates these test ledgers. */
static struct whisky_nt_pool_quota_block exhausted_block, exhausted_default, exhausted_expected;
static struct process exhausted_process, exhausted_want_process;
static u64 random_state = 0x63f061127c5c0ULL;
static pthread_mutex_t ledger_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_barrier_t phase;
static struct whisky_nt_pool_quota_block threaded_block, threaded_target;
static struct process threaded_process, threaded_want_process;

static void *worker(void *argument)
{
    unsigned id = (uintptr_t)argument;

    for (unsigned round = 0; round < 128; ++round) {
        unsigned type = round & 3;
        u64 amount = (id+1)*(round+1);

        pthread_mutex_lock(&ledger_lock);
        assert(whisky_nt_quota_try_charge(&threaded_block, threaded_process.usage,
                                          threaded_process.peak, type, amount));
        pthread_mutex_unlock(&ledger_lock);
        if (target_charge)
            assert(!target_charge(&threaded_target,&threaded_want_process,type,amount));
        if (pthread_barrier_wait(&phase) == PTHREAD_BARRIER_SERIAL_THREAD) {
            assert(threaded_block.entries[type].usage == 36U*(round+1));
            assert(threaded_process.usage[0] == (type == 0 ? 36U*(round+1) : 0));
            assert(threaded_process.usage[1] == (type == 1 ? 36U*(round+1) : 0));
            if (target_charge) {
                assert(!memcmp(&threaded_block,&threaded_target,sizeof(threaded_block)));
                assert(!memcmp(&threaded_process,&threaded_want_process,sizeof(threaded_process)));
            }
        }
        pthread_barrier_wait(&phase);
        pthread_mutex_lock(&ledger_lock);
        assert(!whisky_nt_quota_return_amount(&threaded_block,&threaded_block,
                                              threaded_process.usage,type,amount));
        pthread_mutex_unlock(&ledger_lock);
        if (target_return)
            target_return(&threaded_target,&threaded_want_process,type,amount);
        if (pthread_barrier_wait(&phase) == PTHREAD_BARRIER_SERIAL_THREAD) {
            assert(threaded_block.entries[type].usage == 0);
            assert(threaded_block.entries[type].peak == 36U*(round+1));
            assert(threaded_process.usage[0] == 0 && threaded_process.usage[1] == 0);
            if (target_charge) {
                assert(!memcmp(&threaded_block,&threaded_target,sizeof(threaded_block)));
                assert(!memcmp(&threaded_process,&threaded_want_process,sizeof(threaded_process)));
            }
        }
        pthread_barrier_wait(&phase);
    }
    return NULL;
}

static void concurrent(void)
{
    pthread_t tasks[8];

    memset(&threaded_block,0,sizeof(threaded_block));
    memset(&threaded_target,0,sizeof(threaded_target));
    memset(&threaded_process,0,sizeof(threaded_process));
    memset(&threaded_want_process,0,sizeof(threaded_want_process));
    for (unsigned type = 0; type < 4; ++type)
        threaded_block.entries[type].limit = threaded_target.entries[type].limit = ~0ULL;
    assert(!pthread_barrier_init(&phase,NULL,8));
    for (unsigned id = 0; id < 8; ++id)
        assert(!pthread_create(&tasks[id],NULL,worker,(void *)(uintptr_t)id));
    for (unsigned id = 0; id < 8; ++id)
        assert(!pthread_join(tasks[id],NULL));
    assert(!pthread_barrier_destroy(&phase));
    puts("concurrent workers=8 rounds=128 held/released usage/peaks/process isolation passed");
}

static u64 next_random(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return random_state;
}

static void compare(u32 type, int process_present, u64 usage, u64 peak,
                    u64 limit, u64 amount, u64 process_usage, u64 process_peak)
{
    struct whisky_nt_pool_quota_block block, expected;
    struct process process, want_process;
    u32 status, want_status;
    bool ok;

    memset(&block, 0xa5, sizeof(block));
    for (unsigned i = 0; i < 4; ++i) {
        block.entries[i].usage = usage ^ i;
        block.entries[i].peak = peak ^ i;
        block.entries[i].limit = limit;
        block.entries[i].growth_link = NULL;
    }
    block.entries[type].usage = usage;
    block.entries[type].peak = peak;
    memset(&process, 0x5a, sizeof(process));
    for (unsigned i = 0; i < 2; ++i) {
        process.usage[i] = process_usage;
        process.peak[i] = process_peak;
    }
    expected = block;
    want_process = process;
    want_status = target_charge(&expected, process_present ? &want_process : NULL, type, amount);
    ok = whisky_nt_quota_try_charge(&block, process_present ? process.usage : NULL,
                                    process_present ? process.peak : NULL, type, amount);
    status = ok ? 0 : whisky_nt_quota_denial_status(type);
    ++calls;
    charged += ok;
    rejected += !ok;
    if (status != want_status || memcmp(&block, &expected, sizeof(block)) ||
        memcmp(&process, &want_process, sizeof(process))) {
        fprintf(stderr, "charge mismatch call=%" PRIu64 " type=%u process=%d input=%" PRIx64
                ",%" PRIx64 ",%" PRIx64 ",%" PRIx64 " status=%x target=%x\n",
                calls,type,process_present,usage,peak,limit,amount,status,want_status);
        exit(1);
    }
    /* This charge/return comparison uses legitimate returns. Separate guarded
     * exhaustion cases observe the original bugcheck call boundary below. */
    amount = amount > block.entries[type].usage ? block.entries[type].usage : amount;
    target_return(&expected, process_present ? &want_process : NULL, type, amount);
    if (whisky_nt_quota_return_amount(&block, &block, process_present ? process.usage : NULL, type, amount) ||
        memcmp(&block, &expected, sizeof(block)) || memcmp(&process, &want_process, sizeof(process))) {
        fprintf(stderr, "return mismatch call=%" PRIu64 " type=%u\n",calls,type);
        exit(1);
    }
    ++returned;
}

static void golden(void)
{
    for (unsigned type = 0; type < 4; ++type) {
        struct whisky_nt_pool_quota_block block = {0}, saved;
        u64 usage[2] = {10,20}, peak[2] = {11,21};
        u32 statuses[] = {0xc0000044,0xc0000044,0xc000012c,0xc00000a1};
        assert(whisky_nt_quota_denial_status(type) == statuses[type]);
        block.entries[type].limit = 17;
        assert(whisky_nt_quota_try_charge(&block,usage,peak,type,17));
        assert(block.entries[type].usage == 17 && block.entries[type].peak == 17);
        for (unsigned i = 0; i < 2; ++i) {
            assert(usage[i] == (i == type ? (i ? 37U : 27U) : (i ? 20U : 10U)));
            assert(peak[i] == (i == type ? usage[i] : (i ? 21U : 11U)));
        }
        saved = block;
        assert(!whisky_nt_quota_try_charge(&block,usage,peak,type,1));
        assert(!memcmp(&block,&saved,sizeof(block)));
        assert(!whisky_nt_quota_return_amount(&block,&block,usage,type,17));
        assert(block.entries[type].usage == 0 && block.entries[type].peak == 17);
        assert(usage[0] == 10 && usage[1] == 20);
        assert(whisky_nt_quota_return_amount(&block,&block,usage,type,18) == 18);
        assert(usage[0] == 10 && usage[1] == 20);
    }
    puts("golden four-entry status/counters/denial/underflow checks passed");
}

static void spill_golden(void)
{
    static const struct {
        u64 private_usage, default_usage, amount, private_after, default_after, remaining;
        int use_default;
    } cases[] = {
        {3,5,6,0,2,0,0}, {3,5,9,0,0,1,0},
        {~0ULL,~0ULL,~0ULL,0,~0ULL,0,0},
        {0,~0ULL,~0ULL,0,0,0,0},
        {3,5,6,3,0,1,1}, {~0ULL-3,1,~0ULL,0,0,2,0},
        {3,5,0,3,5,0,0}, {3,5,3,0,5,0,0},
        {3,5,8,0,0,0,0}, {3,5,5,3,0,0,1},
    };
    for (unsigned type = 0; type < 4; ++type)
        for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
            struct whisky_nt_pool_quota_block block = {0}, fallback = {0};
            u64 usage[2] = {20,30};
            block.entries[type].usage = cases[i].private_usage;
            fallback.entries[type].usage = cases[i].default_usage;
            block.entries[type].peak = fallback.entries[type].peak = ~0ULL;
            u64 remaining = whisky_nt_quota_return_amount(cases[i].use_default ? &fallback : &block,
                                                          &fallback,usage,type,cases[i].amount);
            assert(remaining == cases[i].remaining);
            assert(block.entries[type].usage == cases[i].private_after);
            assert(fallback.entries[type].usage == cases[i].default_after);
            assert(block.entries[type].peak == ~0ULL && fallback.entries[type].peak == ~0ULL);
            assert(usage[0] == (type == 0 && !remaining ? 20-cases[i].amount : 20));
            assert(usage[1] == (type == 1 && !remaining ? 30-cases[i].amount : 30));
        }
    puts("spill golden=40 selected/default/exhaustion remainder and process ordering passed");
}

static void spill_compare(u32 type, int process_present, int use_default,
                          u64 private_usage, u64 default_usage, u64 amount, u64 process_usage)
{
    struct whisky_nt_pool_quota_block block, fallback, expected;
    struct process process, want_process;

    memset(&block,0xa5,sizeof(block));
    memset(&fallback,0x5a,sizeof(fallback));
    for (unsigned i = 0; i < 4; ++i) {
        block.entries[i].growth_link = fallback.entries[i].growth_link = NULL;
        block.entries[i].usage = private_usage ^ i;
        fallback.entries[i].usage = default_usage ^ i;
    }
    block.entries[type].usage = private_usage;
    fallback.entries[type].usage = default_usage;
    memset(&process,0x3c,sizeof(process));
    process.usage[0] = process.usage[1] = process_usage;
    expected = block;
    *target_default = fallback;
    want_process = process;
    /* Clamp only unsafe target bugcheck inputs. In the private case this
     * sum is formed only when it is proven below amount, avoiding overflow. */
    if (use_default) {
        if (amount > default_usage)
            amount = default_usage;
    } else if (amount > private_usage && amount-private_usage > default_usage) {
        amount = private_usage+default_usage;
    }
    target_return(use_default ? target_default : &expected,
                  process_present ? &want_process : NULL,type,amount);
    assert(!whisky_nt_quota_return_amount(use_default ? &fallback : &block,
                                          &fallback,process_present ? process.usage : NULL,type,amount));
    ++spill_calls;
    default_calls += use_default;
    spills += !use_default && amount > private_usage;
    if (memcmp(&block,&expected,sizeof(block)) || memcmp(&fallback,target_default,sizeof(fallback)) ||
        memcmp(&process,&want_process,sizeof(process))) {
        fprintf(stderr,"spill mismatch call=%" PRIu64 " type=%u default=%d input=%" PRIx64
                ",%" PRIx64 ",%" PRIx64 "\n",spill_calls,type,use_default,private_usage,default_usage,amount);
        exit(1);
    }
}

static void exhausted_signal(int signal, siginfo_t *info, void *context)
{
    ucontext_t *state = context;
    greg_t *registers = state->uc_mcontext.gregs;

    if (signal == SIGSEGV && expect_retirement &&
        (uintptr_t)info->si_addr == (uintptr_t)registers[REG_RIP] &&
        ((uintptr_t)registers[REG_RIP] == excess_entry ||
         (uintptr_t)registers[REG_RIP] == cleanup_entry)) {
        retirement_arguments[0] = registers[REG_RCX];
        retirement_arguments[1] = registers[REG_RDX];
        retirement_arguments[2] = registers[REG_R8];
        retirement_arguments[3] = registers[REG_R9];
        retirement_event = (uintptr_t)registers[REG_RIP] == excess_entry ? 1 : 2;
        expect_retirement = 0;
        siglongjmp(retirement_boundary, 1);
    }
    if (signal == SIGSEGV && expect_credit &&
        (uintptr_t)info->si_addr == excess_entry &&
        (uintptr_t)registers[REG_RIP] == excess_entry) {
        credit_arguments[0] = registers[REG_RCX];
        credit_arguments[1] = registers[REG_RDX];
        credit_arguments[2] = registers[REG_R8];
        credit_arguments[3] = registers[REG_R9];
        expect_credit = 0;
        siglongjmp(credit_boundary, 1);
    }
    if (signal != SIGSEGV || !expect_exhausted ||
        (uintptr_t)info->si_addr != bugcheck_entry ||
        (uintptr_t)registers[REG_RIP] != bugcheck_entry)
        _exit(128 + signal);
    bugcheck_arguments[0] = registers[REG_RCX];
    bugcheck_arguments[1] = registers[REG_RDX];
    bugcheck_arguments[2] = registers[REG_R8];
    bugcheck_arguments[3] = registers[REG_R9];
    bugcheck_arguments[4] = *(const u64 *)(registers[REG_RSP] + 0x28);
    expect_exhausted = 0;
    siglongjmp(exhausted_boundary, 1);
}

static void guarded_target_return(void *block, void *process, u32 type, u64 amount)
{
    if (!sigsetjmp(exhausted_boundary, 1)) {
        expect_exhausted = 1;
        target_return(block, process, type, amount);
        fputs("exhausted target unexpectedly returned\n", stderr);
        exit(1);
    }
}

static void exhausted_compare(u32 type, int process_present, int use_default,
                              u64 private_usage, u64 default_usage, u64 amount)
{
    u64 remaining;

    assert(amount > (use_default ? default_usage : private_usage));
    assert(use_default || amount - private_usage > default_usage);
    memset(&exhausted_block, 0xa5, sizeof(exhausted_block));
    memset(&exhausted_default, 0x5a, sizeof(exhausted_default));
    for (unsigned i = 0; i < 4; ++i)
        exhausted_block.entries[i].growth_link = exhausted_default.entries[i].growth_link = NULL;
    exhausted_block.entries[type].usage = private_usage;
    exhausted_default.entries[type].usage = default_usage;
    exhausted_expected = exhausted_block;
    *target_default = exhausted_default;
    memset(&exhausted_process, 0x3c, sizeof(exhausted_process));
    exhausted_want_process = exhausted_process;
    guarded_target_return(use_default ? target_default : &exhausted_expected,
                          process_present ? &exhausted_want_process : NULL, type, amount);
    remaining = whisky_nt_quota_return_amount(
        use_default ? &exhausted_default : &exhausted_block, &exhausted_default,
        process_present ? exhausted_process.usage : NULL, type, amount);
    assert(remaining == amount - (use_default ? 0 : private_usage) - default_usage);
    assert(bugcheck_arguments[0] == 0x21);
    assert(bugcheck_arguments[1] == (process_present ? (uintptr_t)&exhausted_want_process : 0));
    assert(bugcheck_arguments[2] == type && bugcheck_arguments[3] == amount);
    assert(bugcheck_arguments[4] == remaining);
    assert(!memcmp(&exhausted_block, &exhausted_expected, sizeof(exhausted_block)));
    assert(!memcmp(&exhausted_default, target_default, sizeof(exhausted_default)));
    assert(!memcmp(&exhausted_process, &exhausted_want_process, sizeof(exhausted_process)));
    ++exhausted_calls;
}

static bool guarded_credit_return(void *block, u32 type, u64 amount)
{
    if (sigsetjmp(credit_boundary, 1))
        return true;
    expect_credit = 1;
    target_return(block, NULL, type, amount);
    expect_credit = 0;
    return false;
}

static void credit_golden(void)
{
    static const struct {
        u64 usage, limit, returned, threshold, amount, limit_after, returned_after, due;
        bool growth;
    } cases[] = {
        {2,10,4,5,3,10,4,0,false},
        {2,7,4,5,3,7,4,0,true},
        {2,8,1,5,3,5,4,0,true},
        {2,8,2,5,3,5,5,0,true},
        {2,8,3,5,3,5,0,6,true},
        {2,8,~0ULL,5,3,5,2,0,true},
        {2,8,1,0,3,8,0,1,true},
        {2,8,6,5,0,8,0,6,true},
        {2,8,3,5,~0ULL,3,0,8,true},
        {8,2,8,5,3,2,8,0,true},
        {0,~0ULL,3,~0ULL,~0ULL,~0ULL,3,0,true},
    };
    for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) {
            struct whisky_nt_pool_quota_entry entry = {0};
            entry.usage=cases[i].usage; entry.peak=~0ULL;
            entry.limit=cases[i].limit; entry.returned=cases[i].returned;
            entry.growth_link=cases[i].growth ? (void *)1 : NULL;
            assert(whisky_nt_quota_reclaim_return(&entry,cases[i].threshold,cases[i].amount)==cases[i].due);
            assert(entry.usage==cases[i].usage && entry.peak==~0ULL);
            assert(entry.limit==cases[i].limit_after && entry.returned==cases[i].returned_after);
        }
    puts("credit golden=11 threshold/wrap/zero/list membership passed");
}

static void credit_compare(u32 type, bool growth, u64 usage, u64 limit,
                           u64 returned_credit, u64 threshold, u64 amount)
{
    struct whisky_nt_pool_quota_block block, expected;
    u64 due;
    bool reached;

    memset(&block,0xa5,sizeof(block));
    block.entries[type].usage=usage;
    block.entries[type].limit=limit;
    block.entries[type].returned=returned_credit;
    block.entries[type].growth_link=growth ? (void *)1 : NULL;
    expected=block;
    target_thresholds[type*7]=threshold;
    /* Non-callback paths finish a legitimate return. Callback paths stop
     * BEFORE taking the target's privileged lock or delivering capacity. */
    if (amount>usage) amount=usage;
    due=whisky_nt_quota_reclaim_return(&block.entries[type],threshold,amount);
    reached=guarded_credit_return(&expected,type,amount);
    assert(reached == (due!=0));
    if (reached) {
        assert(credit_arguments[0]==type);
        assert(credit_arguments[1]==(uintptr_t)&expected.entries[type]);
        assert(credit_arguments[2]==due && credit_arguments[3]==0);
    } else {
        assert(!whisky_nt_quota_return_amount(&block,&block,NULL,type,amount));
    }
    assert(!memcmp(&block,&expected,sizeof(block)));
    ++credit_calls;
    credit_handoffs+=reached;
}

static int guarded_retire(void *block)
{
    if (sigsetjmp(retirement_boundary, 1))
        return retirement_event;
    expect_retirement = 1;
    target_retire(block);
    expect_retirement = 0;
    return 0;
}

static void retirement_golden(void)
{
    static const struct {
        u64 limit, returned, due, limit_after, returned_after;
        bool linked;
    } cases[] = {
        {0,0,0,0,0,false}, {5,7,5,5,7,false}, {0,7,0,0,7,false},
        {5,7,12,0,0,true}, {0,7,7,0,0,true}, {5,0,5,0,0,true},
        {~0ULL,1,0,~0ULL,1,true}, {~0ULL,1,0,~0ULL,1,false},
        {~0ULL,2,1,0,0,true}, {~0ULL,~0ULL,~1ULL,0,0,true},
        {1,~0ULL,0,1,~0ULL,true}, {~0ULL,0,~0ULL,~0ULL,0,false},
    };
    for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) {
        struct whisky_nt_pool_quota_entry entry = {0}, saved;
        entry.usage=13;entry.peak=17;entry.limit=cases[i].limit;
        entry.returned=cases[i].returned;entry.growth_link=cases[i].linked ? (void *)1 : NULL;
        saved=entry;
        struct whisky_nt_quota_retirement request=whisky_nt_quota_retire_credit(&entry,0);
        assert(request.amount==cases[i].due && request.unlink==cases[i].linked);
        assert(entry.limit==cases[i].limit_after && entry.returned==cases[i].returned_after);
        assert(entry.usage==13 && entry.peak==17 && entry.growth_link==saved.growth_link);
        entry=saved;
        request=whisky_nt_quota_retire_credit(&entry,3);
        assert(!request.amount && !request.unlink && !memcmp(&entry,&saved,sizeof(entry)));
    }
    puts("retirement golden=12 wrap/list/limit/metadata policy passed");
}

static void retirement_compare(u32 type, bool linked, u32 references, u64 limit, u64 credit)
{
    struct whisky_nt_pool_quota_block block, expected;
    struct whisky_nt_quota_retirement request = {0};
    int event;

    memset(&block,0xa5,sizeof(block));
    for (unsigned i=0; i<4; ++i) {
        block.entries[i].limit=block.entries[i].returned=0;
        block.entries[i].growth_link=NULL;
    }
    block.references=references;
    block.entries[type].limit=limit;
    block.entries[type].returned=credit;
    block.entries[type].growth_link=linked ? (void *)1 : NULL;
    expected=block;
    --block.references;
    if (references==1)
        request=whisky_nt_quota_retire_credit(&block.entries[type],type);
    event=guarded_retire(&expected);
    if (references!=1) {
        assert(event==0);
        ++retirement_retained;
    } else if (request.amount || request.unlink) {
        assert(event==1);
        assert(retirement_arguments[0]==type);
        assert(retirement_arguments[1]==(uintptr_t)&expected.entries[type]);
        assert(retirement_arguments[2]==request.amount && retirement_arguments[3]==request.unlink);
        ++retirement_handoffs;
    } else {
        assert(event==2 && retirement_arguments[0]==(uintptr_t)&expected);
        ++retirement_cleanups;
    }
    assert(!memcmp(&block,&expected,sizeof(block)));
    ++retirement_calls;
}

int main(int argc, char **argv)
{
    static const u64 edges[] = {0,1,2,15,16,17,18,0xffff,0x10000,0x10001,
        0x7fffffff,0x80000000,0xffffffff,0x100000000,0x7fffffffffffffffULL,
        0x8000000000000000ULL,~0ULL-1,~0ULL};
    struct stat st;
    unsigned char *image;
    int fd;

    golden();
    spill_golden();
    credit_golden();
    retirement_golden();
    if (argc == 1) {
        concurrent();
        return 0;
    }
    if (argc != 2)
        return 2;
    fd = open(argv[1],O_RDONLY);
    if (fd < 0 || fstat(fd,&st) || st.st_size < 0xd2e9b0)
        return 2;
    image = mmap(NULL,st.st_size,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE,fd,0);
    close(fd);
    if (image == MAP_FAILED) { perror("map target"); return 2; }
    /* Execute original phase-one initialization. Its only calls are the
     * original metadata setter; no instructions/imports are replaced. */
    init_fn initialize = (init_fn)(image+0xa6f1bc);
    if (!initialize(1))
        return 3;
    for (unsigned type = 0; type < 4; ++type) {
        u32 status;
        memcpy(&status,image+0xcfcb54+type*8,4);
        assert(image[0xcfcb50+type*8] == (type < 2 ? 5 : 0));
        assert(status == whisky_nt_quota_denial_status(type));
        printf("target metadata type=%u flags=%u status=%08x\n",type,image[0xcfcb50+type*8],status);
    }
    if (mprotect(image,st.st_size,PROT_READ|PROT_EXEC))
        return 3;
    /* Caller-supplied test ledger in the original default-block data page.
     * All code stays read/execute; no instruction or callback is patched. */
    if (mprotect(image+0xc53000,0x1000,PROT_READ|PROT_WRITE))
        return 3;
    target_default = (void *)(image+0xc53900);
    target_charge = (charge_fn)(image+0x27c5c0);
    target_return = (return_fn)(image+0x2175a0);
    /* Stop on instruction fetch at KeBugCheckEx before any of it executes.
     * No target instruction is patched and no replacement callback returns. */
    bugcheck_entry = (uintptr_t)(image + 0x3fbca0);
    if (mprotect(image+0x3fb000, 0x1000, PROT_NONE))
        return 3;
    target_retire = (void *)(image + 0x5f7148);
    cleanup_entry = (uintptr_t)(image + 0x909bf8);
    if (mprotect(image+0x909000, 0x1000, PROT_NONE))
        return 3;
    excess_entry = (uintptr_t)(image + 0x31d758);
    target_thresholds = (void *)(image + 0xc1dfc8);
    assert(target_thresholds[0] == 0x10000 && target_thresholds[7] == 0x80000);
    if (mprotect(image+0x31d000, 0x1000, PROT_NONE) ||
        mprotect(image+0xc1d000, 0x2000, PROT_READ|PROT_WRITE))
        return 3;
    struct sigaction action = {.sa_sigaction = exhausted_signal, .sa_flags = SA_SIGINFO};
    struct sigaction old_action;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, &old_action))
        return 3;
    for (unsigned type = 0; type < 4; ++type)
        for (unsigned present = 0; present < 2; ++present)
            for (unsigned i = 0; i < sizeof(edges)/sizeof(edges[0]); ++i)
                for (unsigned j = 0; j < sizeof(edges)/sizeof(edges[0]); ++j)
                    for (unsigned k = 0; k < sizeof(edges)/sizeof(edges[0]); ++k)
                        for (unsigned p = 0; p < 3; ++p)
                            compare(type,present,edges[i],p ? edges[i] : 0,edges[j],edges[k],
                                    p == 2 ? ~0ULL : edges[i],p ? ~0ULL : 0);
    for (unsigned i = 0; i < 1000000; ++i) {
        u64 a=next_random(),b=next_random(),c=next_random(),d=next_random();
        compare(a&3,(a>>2)&1,b,d,c,a&8 ? a : a&0xffff,c,b);
    }
    printf("exact quota charge=%" PRIu64 " success=%" PRIu64 " denial=%" PRIu64
           " legitimate_return=%" PRIu64 " all-four-entries passed\n",calls,charged,rejected,returned);
    for (unsigned type = 0; type < 4; ++type)
        for (unsigned present = 0; present < 2; ++present)
            for (unsigned selected = 0; selected < 2; ++selected)
                for (unsigned i = 0; i < sizeof(edges)/sizeof(edges[0]); ++i)
                    for (unsigned j = 0; j < sizeof(edges)/sizeof(edges[0]); ++j)
                        for (unsigned k = 0; k < sizeof(edges)/sizeof(edges[0]); ++k)
                            spill_compare(type,present,selected,edges[i],edges[j],edges[k],~0ULL);
    for (unsigned i = 0; i < 1000000; ++i) {
        u64 a=next_random(),b=next_random(),c=next_random(),d=next_random();
        spill_compare(a&3,(a>>2)&1,(a>>3)&1,b,c,d,a);
    }
    printf("exact return pairs=%" PRIu64 " private_spills=%" PRIu64 " default_selected=%" PRIu64
           " original-code passed\n",spill_calls,spills,default_calls);
    for (unsigned type = 0; type < 4; ++type)
        for (unsigned present = 0; present < 2; ++present)
            for (unsigned selected = 0; selected < 2; ++selected)
                for (unsigned i = 0; i < sizeof(edges)/sizeof(edges[0]); ++i)
                    for (unsigned j = 0; j < sizeof(edges)/sizeof(edges[0]); ++j)
                        for (unsigned k = 0; k < sizeof(edges)/sizeof(edges[0]); ++k)
                            if (edges[k] > (selected ? edges[j] : edges[i]) &&
                                (selected || edges[k]-edges[i] > edges[j]))
                                exhausted_compare(type,present,selected,edges[i],edges[j],edges[k]);
    for (unsigned i = 0; i < 65536; ++i) {
        u64 a=next_random(),b=next_random(),c=next_random(),d=next_random();
        /* Bound the two ledgers, then construct a strictly greater amount
         * without unsigned overflow. Edge tests above include U64_MAX. */
        b >>= 2; c >>= 2;
        exhausted_compare(a&3,(a>>2)&1,(a>>3)&1,b,c,b+c+1+(d>>2));
    }
    printf("exact exhaustion=%" PRIu64 " drained ledgers/process ordering/bugcheck arguments passed\n",
           exhausted_calls);
    for (unsigned type=0; type<4; ++type)
        for (unsigned growth=0; growth<2; ++growth)
            for (unsigned i=0; i<sizeof(edges)/sizeof(edges[0]); ++i)
                for (unsigned j=0; j<sizeof(edges)/sizeof(edges[0]); ++j)
                    for (unsigned k=0; k<sizeof(edges)/sizeof(edges[0]); ++k)
                        for (unsigned p=0; p<3; ++p)
                            for (unsigned a=0; a<3; ++a)
                                credit_compare(type,growth,edges[i],edges[j],
                                    p==0 ? 0 : p==1 ? edges[k] : ~0ULL,edges[k],
                                    a==0 ? 0 : a==1 ? edges[i] : edges[k]);
    for (unsigned i=0; i<1000000; ++i) {
        u64 a=next_random(),b=next_random(),c=next_random(),d=next_random();
        credit_compare(a&3,(a>>2)&1,b,c,d,a&8 ? a : a&0xffff,a&16 ? b : b>>1);
    }
    printf("exact credit pairs=%" PRIu64 " guarded_handoffs=%" PRIu64
           " full-ledger/threshold/argument ordering passed\n",credit_calls,credit_handoffs);
    for (unsigned type=0; type<4; ++type)
        for (unsigned linked=0; linked<2; ++linked)
            for (unsigned refs=1; refs<3; ++refs)
                for (unsigned i=0; i<sizeof(edges)/sizeof(edges[0]); ++i)
                    for (unsigned j=0; j<sizeof(edges)/sizeof(edges[0]); ++j)
                        retirement_compare(type,linked,refs,edges[i],edges[j]);
    for (unsigned i=0; i<1000000; ++i) {
        u64 a=next_random(),b=next_random(),c=next_random();
        retirement_compare(a&3,(a>>2)&1,1+((a>>3)&1),b,c);
    }
    printf("exact retirement pairs=%" PRIu64 " handoffs=%" PRIu64 " cleanups=%" PRIu64
           " retained=%" PRIu64 " reference/credit/unlink ordering passed\n",
           retirement_calls,retirement_handoffs,retirement_cleanups,retirement_retained);
    concurrent();
    assert(!sigaction(SIGSEGV, &old_action, NULL));
    munmap(image,st.st_size);
    return 0;
}
