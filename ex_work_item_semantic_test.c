/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>

struct whisky_ex_work_queue_item {
    void *flink;
    void *blink;
    void (*worker_routine)(void *);
    void *parameter;
};

struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};
_Static_assert(sizeof(struct exception_record) == 152, "EXCEPTION_RECORD64");

typedef int32_t NTSTATUS;

__declspec(dllimport) uint8_t ExTryQueueWorkItem(
    struct whisky_ex_work_queue_item *item, uint32_t queue_type);
__declspec(dllimport) void ExQueueWorkItem(
    struct whisky_ex_work_queue_item *item, uint32_t queue_type);
__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *,
    uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *IoAllocateWorkItem(void *);
__declspec(dllimport) void IoQueueWorkItem(void *, void (*)(void *, void *),
    uint32_t, void *);
__declspec(dllimport) void IoFreeWorkItem(void *);
__declspec(dllimport) void IoQueueWorkItemEx(void *,
    void (*)(void *, void *, void *), uint32_t, void *);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) uint8_t KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) void KeEnterCriticalRegion(void);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(
    int8_t wait_mode, uint8_t alertable, const int64_t *interval);

_Static_assert(sizeof(struct whisky_ex_work_queue_item) == 0x20, "WORK_QUEUE_ITEM");

struct blocking_slot {
    struct whisky_ex_work_queue_item item;
    volatile int32_t release;
    void *thread;
};
static volatile int32_t started_workers;
static volatile int32_t finished_workers;
static volatile int32_t fallback_completed;
static volatile int32_t callback_errors;
static volatile int32_t fallback_calls;
static struct blocking_slot blocking_slots[128];
static struct whisky_ex_work_queue_item fallback_item;
static struct whisky_ex_work_queue_item after_drain_item;
static void *device_object;
static void *io_work_item;
static void *io_ex_work_item;
static volatile int32_t io_ex_completed;
static volatile int32_t io_completed;
static volatile int32_t io_submitted;

static void unload(void *driver)
{
    (void)driver;
    if (device_object)
        IoDeleteDevice(device_object);
}

static void (*volatile unload_pointer)(void *) = unload;

static int32_t atomic_load(volatile int32_t *value)
{
    return __atomic_load_n(value, __ATOMIC_ACQUIRE);
}

static void atomic_increment(volatile int32_t *value)
{
    __atomic_add_fetch(value, 1, __ATOMIC_RELEASE);
}

static void atomic_store(volatile int32_t *value, int32_t next)
{
    __atomic_store_n(value, next, __ATOMIC_RELEASE);
}

static int wait_for_count(volatile int32_t *value, int32_t expected)
{
    const int64_t interval = -100000;

    for (unsigned int attempt = 0; attempt < 500; ++attempt) {
        if (atomic_load(value) >= expected)
            return 1;
        KeDelayExecutionThread(0, 0, &interval);
    }
    return atomic_load(value) >= expected;
}

static void blocking_worker(void *context)
{
    struct blocking_slot *slot = context;

    slot->thread = KeGetCurrentThread();
    if (!slot->thread || slot->item.flink ||
        slot->item.blink != (void *)(uintptr_t)0x1234 || KeGetCurrentIrql())
        atomic_increment(&callback_errors);
    atomic_increment(&started_workers);
    while (!atomic_load(&slot->release)) {
        const int64_t interval = -10000;

        KeDelayExecutionThread(0, 0, &interval);
        if (slot->thread != KeGetCurrentThread() || KeGetCurrentIrql())
            atomic_increment(&callback_errors);
    }
    atomic_increment(&finished_workers);
}

static void fallback_worker(void *context)
{
    struct whisky_ex_work_queue_item *item = context;
    void *thread = KeGetCurrentThread();

    const int64_t interval = -10000;

    KeDelayExecutionThread(0, 0, &interval);
    if (!thread || thread != KeGetCurrentThread() ||
        item->flink || KeGetCurrentIrql())
        atomic_increment(&callback_errors);
    atomic_increment(&fallback_calls);
    if (atomic_load(&fallback_calls) < 8)
        ExQueueWorkItem(item, 0x30);
    else
        atomic_store(&fallback_completed, 1);
}

static void after_drain_worker(void *context)
{
    (void)context;
    atomic_increment(&fallback_completed);
}

static volatile int32_t resubmitted;
static volatile int32_t original_returning;
static void *resubmit_item;

static void second_submission(void *device, void *context, void *item)
{
    if (item != resubmit_item || context != &resubmitted ||
        device != device_object || KeGetCurrentIrql() != 0)
        atomic_increment(&callback_errors);
    IoFreeWorkItem(item);
    atomic_increment(&resubmitted);
}

static void first_submission(void *device, void *context)
{
    void *thread = KeGetCurrentThread();
    void *item = resubmit_item;
    uint8_t previous = KeRaiseIrqlToDpcLevel();

    IoQueueWorkItemEx(item, second_submission, 0x30, (void *)&resubmitted);
    KeLowerIrql(previous);
    /* The other worker may free the item before this invocation returns. */
    if (!wait_for_count(&resubmitted, 1) || device != device_object ||
        context != &original_returning || KeGetCurrentThread() != thread ||
        KeGetCurrentIrql() != 0)
        atomic_increment(&callback_errors);
    atomic_increment(&original_returning);
}

static void io_worker(void *device, void *context)
{
    void *thread = KeGetCurrentThread();
    const int64_t interval = -10000;

    if (device != device_object || context != &io_completed || !thread)
        atomic_increment(&callback_errors);
    IoFreeWorkItem(io_work_item);
    io_work_item = NULL;
    KeDelayExecutionThread(0, 0, &interval);
    if (KeGetCurrentThread() != thread || KeGetCurrentIrql())
        atomic_increment(&callback_errors);
    atomic_store(&io_completed, 1);
}

static void io_extended_worker(void *device, void *context, void *work_item)
{
    void *thread = KeGetCurrentThread();
    const int64_t interval = -10000;

    if (device != device_object || context != &io_ex_completed ||
        work_item != io_ex_work_item || !thread)
        atomic_increment(&callback_errors);
    IoFreeWorkItem(work_item);
    io_ex_work_item = NULL;
    KeDelayExecutionThread(0, 0, &interval);
    if (KeGetCurrentThread() != thread || KeGetCurrentIrql())
        atomic_increment(&callback_errors);
    atomic_store(&io_ex_completed, 1);
}

static volatile unsigned fault_count;

static int access_filter(struct exception_pointers *p)
{
    const struct exception_record *record = p->record;

    if (record->code != 0xc0000005 || record->flags || record->count != 2 ||
        record->information[0] || record->information[1] || !record->address)
        return 0;
    ++fault_count;
    return 1;
}

static int32_t run_test(void)
{
    struct whisky_ex_work_queue_item *rejected = NULL;
    static const struct whisky_ex_work_queue_item readonly_item = {
        .blink = (void *)(uintptr_t)0x1234,
        .worker_routine = after_drain_worker,
    };
    unsigned int accepted = 0;
    unsigned int attempt;
    int32_t result = 0;
    const int64_t interval = -10000;
    void *const stale_blink = (void *)(uintptr_t)0x1234;

    atomic_store(&started_workers, 0);
    atomic_store(&finished_workers, 0);
    atomic_store(&fallback_completed, 0);
    atomic_store(&fallback_calls, 0);
    atomic_store(&callback_errors, 0);
    atomic_store(&io_completed, 0);
    atomic_store(&io_ex_completed, 0);
    atomic_store(&io_submitted, 0);

    for (unsigned int index = 0; index < 128; ++index) {
        struct blocking_slot *slot = &blocking_slots[index];
        struct whisky_ex_work_queue_item *item = &slot->item;

        atomic_store(&slot->release, 0);
        slot->thread = NULL;
        item->flink = NULL;
        item->blink = stale_blink;
        item->worker_routine = blocking_worker;
        item->parameter = slot;
        if (!ExTryQueueWorkItem(item, 0x30)) {
            rejected = item;
            break;
        }
        ++accepted;
        if (!wait_for_count(&started_workers, (int32_t)accepted)) {
            result = (int32_t)0xe01b0001;
            goto drain;
        }
    }
    if (!accepted || !rejected || rejected->flink ||
        rejected->blink != stale_blink) {
        result = (int32_t)0xe01b0002;
        goto drain;
    }

    fallback_item.flink = NULL;
    fallback_item.blink = stale_blink;
    fallback_item.worker_routine = fallback_worker;
    fallback_item.parameter = &fallback_item;
    ExQueueWorkItem(&fallback_item, 0x30);
    atomic_store(&io_submitted, 1);
    IoQueueWorkItem(io_work_item, io_worker, 0x30, (void *)&io_completed);
    IoQueueWorkItemEx(io_ex_work_item, io_extended_worker, 0x30,
                       (void *)&io_ex_completed);
    /* Both APIs must deliver while the original workers remain asleep. */
    if (!wait_for_count(&fallback_completed, 1) ||
        !wait_for_count(&io_completed, 1) || !wait_for_count(&io_ex_completed, 1)) {
        result = (int32_t)0xe01b0004;
        goto drain;
    }

drain:
    for (unsigned int index = 0; index < accepted; ++index)
        atomic_store(&blocking_slots[index].release, 1);
    if (!wait_for_count(&finished_workers, (int32_t)accepted))
        return (int32_t)0xe01b0005;
    if (atomic_load(&io_submitted) &&
        (!wait_for_count(&io_completed, 1) || !wait_for_count(&io_ex_completed, 1)))
        return (int32_t)0xe01b0011;
    if (result)
        return result;
    if (atomic_load(&callback_errors) || atomic_load(&fallback_calls) != 8)
        return (int32_t)0xe01b0006;

    atomic_store(&resubmitted, 0);
    atomic_store(&original_returning, 0);
    resubmit_item = IoAllocateWorkItem(device_object);
    if (!resubmit_item)
        return (int32_t)0xe01b0017;
    IoQueueWorkItem(resubmit_item, first_submission, 0x30,
                    (void *)&original_returning);
    if (!wait_for_count(&original_returning, 1) ||
        atomic_load(&resubmitted) != 1 || atomic_load(&callback_errors))
        return (int32_t)0xe01b0018;

    after_drain_item.flink = NULL;
    after_drain_item.blink = stale_blink;
    after_drain_item.worker_routine = after_drain_worker;
    after_drain_item.parameter = NULL;
    for (attempt = 0; attempt < 500; ++attempt) {
        if (ExTryQueueWorkItem(&after_drain_item, 0x30))
            break;
        if (after_drain_item.flink || after_drain_item.blink != stale_blink)
            return (int32_t)0xe01b0008;
        KeDelayExecutionThread(0, 0, &interval);
    }
    if (attempt == 500 || !wait_for_count(&fallback_completed, 2))
        return (int32_t)0xe01b0009;
    for (attempt = 0; attempt < 500; ++attempt) {
        uint8_t old_irql = KeRaiseIrqlToDpcLevel();
        uint8_t accepted = ExTryQueueWorkItem(
            (struct whisky_ex_work_queue_item *)&readonly_item, 0x30);
        uint8_t observed_irql = KeGetCurrentIrql();

        KeLowerIrql(old_irql);
        if (observed_irql != 2)
            return (int32_t)0xe01b0015;
        if (accepted)
            return wait_for_count(&fallback_completed, 3) ?
                0 : (int32_t)0xe01b0012;
        KeDelayExecutionThread(0, 0, &interval);
    }
    return (int32_t)0xe01b0013;
}

#if defined(WHISKY_TEST_WORKER_EXIT_IRQL) || defined(WHISKY_TEST_WORKER_EXIT_APC)
static void invalid_worker(void *context)
{
    (void)context;
#ifdef WHISKY_TEST_WORKER_EXIT_IRQL
    KeRaiseIrqlToDpcLevel();
#else
    KeEnterCriticalRegion();
#endif
}
static struct whisky_ex_work_queue_item invalid_item = {
    .worker_routine = invalid_worker,
};
#endif

int32_t DriverEntry(void *driver, const void *registry_path)
{
    (void)registry_path;
    *(void **)((unsigned char *)driver + 0x68) = unload_pointer;
#if defined(WHISKY_TEST_WORKER_EXIT_IRQL) || defined(WHISKY_TEST_WORKER_EXIT_APC)
    const int64_t interval = -10000000;

    ExQueueWorkItem(&invalid_item, 0x30);
    KeDelayExecutionThread(0, 0, &interval);
    return (int32_t)0xe01b00ff;
#else
    __try {
        ExTryQueueWorkItem(NULL, 64);
    } __except(access_filter(_exception_info())) {
    }
    __try {
        ExQueueWorkItem(NULL, 64);
    } __except(access_filter(_exception_info())) {
    }
    if (fault_count != 2)
        return (int32_t)0xe01b0014;
    NTSTATUS status = IoCreateDevice(driver, 0, NULL, 0x22, 0, 0, &device_object);

    if (status)
        return status;
    io_work_item = IoAllocateWorkItem(device_object);
    if (!io_work_item) {
        IoDeleteDevice(device_object);
        device_object = NULL;
        return (int32_t)0xe01b0010;
    }
    io_ex_work_item = IoAllocateWorkItem(device_object);
    if (!io_ex_work_item) {
        IoFreeWorkItem(io_work_item);
        io_work_item = NULL;
        IoDeleteDevice(device_object);
        device_object = NULL;
        return (int32_t)0xe01b0016;
    }
    status = run_test();
    if (!atomic_load(&io_submitted)) {
        IoFreeWorkItem(io_work_item);
        IoFreeWorkItem(io_ex_work_item);
    }
    return status;
#endif
}
