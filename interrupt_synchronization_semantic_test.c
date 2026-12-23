/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
struct list_head { struct list_head *next, *prev; };

/* Exact 19041.2965 native representation, independent of physical routing. */
struct whisky_nt_isr_dpc_sequence {
    u32 sequence_number;
    u32 padding0;
    u64 isr_time;
    u64 isr_count;
    u64 dpc_time;
    u64 dpc_count;
};

struct whisky_nt_isr_dpc_stats {
    u64 isr_time;
    u64 isr_time_start;
    u64 isr_count;
    u64 dpc_time;
    u64 dpc_time_start;
    u64 dpc_count;
    u8 isr_active;
    u8 reserved[7];
    struct whisky_nt_isr_dpc_sequence dpc_watchdog;
};

struct whisky_nt_kinterrupt_layout {
    u16 type;
    u16 size;
    u32 padding0;
    struct list_head interrupt_list_entry;
    void *service_routine;
    void *message_service_routine;
    u32 message_index;
    u32 padding1;
    void *service_context;
    u64 spin_lock;
    u32 tick_count;
    u32 padding2;
    u64 *actual_lock;
    void *dispatch_address;
    u32 vector;
    u8 irql;
    u8 synchronize_irql;
    u8 floating_save;
    u8 connected;
    u32 number;
    u8 share_vector;
    u8 emulate_active_both;
    u16 active_count;
    s32 internal_state;
    u32 mode;
    u32 polarity;
    u32 service_count;
    u32 dispatch_count;
    u32 padding3;
    void *passive_event;
    void *trap_frame;
    void *disconnect_data;
    void *service_thread;
    void *connection_data;
    void *interrupt_track_entry;
    struct whisky_nt_isr_dpc_stats isr_dpc_stats;
    void *redirect_object;
    void *physical_device_object;
};
_Static_assert(sizeof(struct whisky_nt_isr_dpc_sequence) == 0x28, "exact NT interrupt layout");
_Static_assert(sizeof(struct whisky_nt_isr_dpc_stats) == 0x60, "exact NT interrupt layout");
_Static_assert(sizeof(struct whisky_nt_kinterrupt_layout) == 0x120, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout,
                       service_routine) == 0x18, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout, service_context) == 0x30, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout, actual_lock) == 0x48, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout, synchronize_irql) == 0x5d, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout,
                       passive_event) == 0x80, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout,
                       trap_frame) == 0x88, "exact NT interrupt layout");
_Static_assert(offsetof(struct whisky_nt_kinterrupt_layout, physical_device_object) ==
              0x118, "exact NT interrupt layout");


#define NT_API __declspec(dllimport)
NT_API u8 KeAcquireInterruptSpinLock(struct whisky_nt_kinterrupt_layout *);
NT_API void KeReleaseInterruptSpinLock(struct whisky_nt_kinterrupt_layout *, u8);
NT_API u8 KeSynchronizeExecution(struct whisky_nt_kinterrupt_layout *, u8 (*)(void *), void *);
NT_API u8 KeGetCurrentIrql(void);
NT_API void KeInitializeEvent(void *, u32, u8);
NT_API s32 KeSetEvent(void *, s32, u8);
NT_API s32 KeWaitForSingleObject(void *, u32, u8, u8, const int64_t *);
NT_API s32 PsCreateSystemThread(void **, u32, void *, void *, void *, void (*)(void *), void *);
NT_API s32 ZwWaitForSingleObject(void *, u8, const int64_t *);
NT_API s32 ZwClose(void *);
NT_API void *KeGetCurrentThread(void);
NT_API void PsTerminateSystemThread(s32);
NT_API void KeEnterCriticalRegion(void);
NT_API void KeLeaveCriticalRegion(void);
NT_API void KeEnterGuardedRegion(void);
NT_API void KeLeaveGuardedRegion(void);
NT_API u8 KeAreApcsDisabled(void);
NT_API u8 KeAreAllApcsDisabled(void);

static struct whisky_nt_kinterrupt_layout first_interrupt, second_interrupt;
static struct whisky_nt_kinterrupt_layout passive_interrupt;
static u64 first_lock, second_lock;
static _Alignas(8) u8 passive_event[24], entered[24], release_event[24];
static _Alignas(8) u8 second_ready[24], second_done[24];
static const int64_t timeout = -50000000;
static const int64_t short_timeout = -100000;
static volatile u32 failure, protected_count, callback_count, active_callbacks;
static volatile u32 passive_calls;
static volatile u8 second_result;

static u64 read_flags(void)
{
    u64 flags;
    __asm__ volatile("pushfq; popq %0" : "=r"(flags) : : "memory");
    return flags;
}

static void fail(u32 step)
{
    u32 clear = 0;
    __atomic_compare_exchange_n(&failure, &clear, step, 0,
                                __ATOMIC_RELAXED, __ATOMIC_RELAXED);
}

static void verify_native_apc_state(void)
{
    u8 *thread = KeGetCurrentThread();
    volatile int16_t *kernel_disable = (void *)(thread + 0x1e4);
    volatile int16_t *special_disable = (void *)(thread + 0x1e6);

    if (*kernel_disable || *special_disable || KeAreApcsDisabled() ||
        KeAreAllApcsDisabled())
        fail(18);
    KeEnterCriticalRegion();
    if (*kernel_disable != -1 || *special_disable ||
        !KeAreApcsDisabled() || KeAreAllApcsDisabled())
        fail(19);
    /* Native inline region operations and exported operations share state. */
    --*kernel_disable;
    KeLeaveCriticalRegion();
    if (*kernel_disable != -1 || !KeAreApcsDisabled())
        fail(20);
    KeLeaveCriticalRegion();
    if (*kernel_disable || KeAreApcsDisabled())
        fail(21);
    KeEnterGuardedRegion();
    if (*special_disable != -1 || !KeAreApcsDisabled() ||
        !KeAreAllApcsDisabled())
        fail(22);
    --*special_disable;
    KeLeaveGuardedRegion();
    if (*special_disable != -1 || !KeAreAllApcsDisabled())
        fail(23);
    KeLeaveGuardedRegion();
    if (*special_disable || KeAreApcsDisabled() || KeAreAllApcsDisabled())
        fail(24);
}

static u8 synchronized(void *context)
{
    if (context != (void *)&callback_count || KeGetCurrentIrql() != 5 ||
        !(first_lock & 1) || (read_flags() & 0x200))
        fail(1);
    ++callback_count;
    return 0xa5;
}

static void dirql_worker(void *context)
{
    (void)context;
    for (u32 index = 0; index < 64; ++index) {
        u64 original_flags = read_flags();
        u8 previous = KeAcquireInterruptSpinLock(&first_interrupt);
        u8 nested;

        if (previous || KeGetCurrentIrql() != 5 ||
            !(first_lock & 1) || (read_flags() & 0x200))
            fail(2);
        nested = KeAcquireInterruptSpinLock(&second_interrupt);
        if (nested != 5 || KeGetCurrentIrql() != 7 || !(second_lock & 1))
            fail(3);
        KeReleaseInterruptSpinLock(&second_interrupt, nested);
        if (KeGetCurrentIrql() != 5 || second_lock || (read_flags() & 0x200))
            fail(4);
        ++protected_count;
        KeReleaseInterruptSpinLock(&first_interrupt, previous);
        if (KeGetCurrentIrql() || ((read_flags() ^ original_flags) & 0x200))
            fail(5);
        if (KeSynchronizeExecution(&first_interrupt, synchronized,
                                   (void *)&callback_count) != 0xa5)
            fail(6);
    }
    PsTerminateSystemThread(0);
}

struct passive_call {
    int16_t apc_disable;
    u8 first;
};
static struct passive_call first_call, second_call;

static u8 passive(void *context)
{
    struct passive_call *call = context;
    u8 *thread = KeGetCurrentThread();
    u32 previous = __atomic_fetch_add(&active_callbacks, 1, __ATOMIC_ACQ_REL);

    if (previous || KeGetCurrentIrql() ||
        *(int16_t *)(thread + 0x1e4) != call->apc_disable - 1)
        fail(7);
    if (call->first) {
        KeSetEvent(entered, 0, 0);
        if (KeWaitForSingleObject(release_event, 0, 0, 0, &timeout))
            fail(8);
    }
    __atomic_add_fetch(&passive_calls, 1, __ATOMIC_RELAXED);
    __atomic_sub_fetch(&active_callbacks, 1, __ATOMIC_RELEASE);
    return call->first ? 0x5a : 0xc3;
}

static void passive_worker(void *context)
{
    struct passive_call *call = context;
    u8 *thread = KeGetCurrentThread();
    u8 result;

    call->apc_disable = *(int16_t *)(thread + 0x1e4);
    if (!call->first)
        KeSetEvent(second_ready, 0, 0);
    result = KeSynchronizeExecution(&passive_interrupt, passive, call);
    if (result != (call->first ? 0x5a : 0xc3) ||
        *(int16_t *)(thread + 0x1e4) != call->apc_disable || KeGetCurrentIrql())
        fail(9);
    if (!call->first) {
        second_result = result;
        KeSetEvent(second_done, 0, 0);
    }
    PsTerminateSystemThread(0);
}

static s32 join_thread(void *handle)
{
    s32 status = ZwWaitForSingleObject(handle, 0, &timeout);
    s32 close_status = ZwClose(handle);

    return status ? status : close_status;
}

static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_pointer)(void *) = unload;

s32 DriverEntry(void *driver, void *registry_path)
{
    void *threads[2] = {0, 0};
    s32 status;

    (void)registry_path;
    verify_native_apc_state();
    if (failure)
        return (s32)(0xe0010800U + failure);
    first_interrupt.type = second_interrupt.type = passive_interrupt.type = 0x16;
    first_interrupt.size = second_interrupt.size = passive_interrupt.size = 0x120;
    first_interrupt.actual_lock = &first_lock;
    first_interrupt.irql = first_interrupt.synchronize_irql = 5;
    second_interrupt.actual_lock = &second_lock;
    second_interrupt.irql = second_interrupt.synchronize_irql = 7;
    passive_interrupt.passive_event = passive_event;
    KeInitializeEvent(passive_event, 1, 1);
    KeInitializeEvent(entered, 0, 0);
    KeInitializeEvent(release_event, 0, 0);
    KeInitializeEvent(second_ready, 0, 0);
    KeInitializeEvent(second_done, 0, 0);

    for (u32 index = 0; index < 2; ++index) {
        status = PsCreateSystemThread(&threads[index], 0x1fffff, 0, 0, 0,
                                       dirql_worker, 0);
        if (status < 0) {
            fail(10);
            break;
        }
    }
    for (u32 index = 0; index < 2; ++index) {
        if (threads[index] && join_thread(threads[index]))
            fail(11);
        threads[index] = 0;
    }
    if (protected_count != 128 || callback_count != 128 || first_lock || second_lock)
        fail(12);
    if (failure)
        return (s32)(0xe0010800U + failure);

    first_call.first = 1;
    status = PsCreateSystemThread(&threads[0], 0x1fffff, 0, 0, 0,
                                   passive_worker, &first_call);
    if (status < 0)
        return status;
    if (KeWaitForSingleObject(entered, 0, 0, 0, &timeout)) {
        fail(13);
        goto release;
    }
    status = PsCreateSystemThread(&threads[1], 0x1fffff, 0, 0, 0,
                                   passive_worker, &second_call);
    if (status < 0) {
        fail(14);
        goto release;
    }
    if (KeWaitForSingleObject(second_ready, 0, 0, 0, &timeout) ||
        KeWaitForSingleObject(second_done, 0, 0, 0, &short_timeout) != 0x102 ||
        __atomic_load_n(&passive_calls, __ATOMIC_ACQUIRE))
        fail(15);
release:
    KeSetEvent(release_event, 0, 0);
    for (u32 index = 0; index < 2; ++index)
        if (threads[index] && join_thread(threads[index]))
            fail(16);
    if (passive_calls != 2 || active_callbacks || second_result != 0xc3)
        fail(17);
    if (failure)
        return (s32)(0xe0010800U + failure);
    *(void (**)(void *))((u8 *)driver + 0x68) = unload_pointer;
    return 0;
}
