#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint8_t BOOLEAN;
typedef uint8_t KIRQL;

typedef struct {
    uint8_t bytes[0x18];
} KEVENT;

typedef struct {
    int32_t count;
    uint32_t padding;
    void *owner;
    uint32_t contention;
    uint32_t padding2;
    KEVENT event;
    uint32_t old_irql;
    uint32_t padding3;
} FAST_MUTEX;

typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

_Static_assert(sizeof(FAST_MUTEX) == 0x38, "FAST_MUTEX x64 layout");

__declspec(dllimport) void ExAcquireFastMutexUnsafe(FAST_MUTEX *mutex);
__declspec(dllimport) void ExReleaseFastMutexUnsafe(FAST_MUTEX *mutex);
__declspec(dllimport) void ExAcquireFastMutex(FAST_MUTEX *mutex);
__declspec(dllimport) void ExReleaseFastMutex(FAST_MUTEX *mutex);
__declspec(dllimport) void KeEnterCriticalRegion(void);
__declspec(dllimport) void KeLeaveCriticalRegion(void);
__declspec(dllimport) BOOLEAN KeAreApcsDisabled(void);
__declspec(dllimport) BOOLEAN KeAreAllApcsDisabled(void);
__declspec(dllimport) KIRQL KeGetCurrentIrql(void);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void KeInitializeEvent(KEVENT *event, int type,
                                             BOOLEAN state);
__declspec(dllimport) int32_t KeReadStateEvent(KEVENT *event);
__declspec(dllimport) int32_t KeSetEvent(KEVENT *event, int increment,
                                         BOOLEAN wait);
__declspec(dllimport) int32_t KeClearEvent(KEVENT *event);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(
    uint8_t mode, BOOLEAN alertable, const int64_t *interval);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(
    void **handle, uint32_t access, void *attributes, void *process,
    void *client_id, void (*start)(void *), void *context);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS status);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(
    void *handle, BOOLEAN alertable, const int64_t *timeout);
__declspec(dllimport) NTSTATUS ZwClose(void *handle);

static FAST_MUTEX test_mutex = {.count = 1};
static volatile uint32_t workers_inside;
static volatile uint32_t worker_results[2];

static void mutex_worker(void *context)
{
    uintptr_t index = (uintptr_t)context;
    KIRQL initial = KeGetCurrentIrql();
    NTSTATUS status = 0;

    if (index == 0) {
        KeEnterCriticalRegion();
        ExAcquireFastMutexUnsafe(&test_mutex);
        if (KeGetCurrentIrql() != initial || !KeAreApcsDisabled())
            status = 0xc0010807;
    } else {
        ExAcquireFastMutex(&test_mutex);
        if (KeGetCurrentIrql() != 1 || !KeAreAllApcsDisabled() ||
            test_mutex.old_irql != initial)
            status = 0xc0010808;
    }
    if (__atomic_add_fetch(&workers_inside, 1, __ATOMIC_SEQ_CST) != 1 ||
        test_mutex.owner != KeGetCurrentThread())
        status = 0xc0010809;
    __atomic_sub_fetch(&workers_inside, 1, __ATOMIC_SEQ_CST);
    if (index == 0) {
        ExReleaseFastMutexUnsafe(&test_mutex);
        KeLeaveCriticalRegion();
    } else {
        ExReleaseFastMutex(&test_mutex);
    }
    if (KeGetCurrentIrql() != initial)
        status = 0xc001080a;
    worker_results[index] = (uint32_t)status;
    PsTerminateSystemThread(status);
}

static NTSTATUS check_contended_mutex(void)
{
    const int64_t poll_interval = -10000;
    const int64_t join_timeout = -50000000;
    void *workers[2];
    NTSTATUS status = 0;
    unsigned int attempts;

    workers[0] = 0;
    workers[1] = 0;
    KeEnterCriticalRegion();
    ExAcquireFastMutexUnsafe(&test_mutex);
    for (uintptr_t index = 0; index < 2; ++index) {
        worker_results[index] = 0xc001080b;
        status = PsCreateSystemThread(&workers[index], 0x100000, 0, 0, 0,
                                      mutex_worker, (void *)index);
        if (status)
            break;
    }
    if (!status) {
        for (attempts = 0; attempts < 2000; ++attempts) {
            if (__atomic_load_n(&test_mutex.count, __ATOMIC_ACQUIRE) == 8)
                break;
            KeDelayExecutionThread(0, 0, &poll_interval);
        }
        if (attempts == 2000 || test_mutex.owner != KeGetCurrentThread() ||
            test_mutex.contention != 2 || KeReadStateEvent(&test_mutex.event))
            status = 0xc001080c;
    }
    ExReleaseFastMutexUnsafe(&test_mutex);
    KeLeaveCriticalRegion();

    for (unsigned int index = 0; index < 2; ++index) {
        if (workers[index]) {
            NTSTATUS waited = ZwWaitForSingleObject(workers[index], 0, &join_timeout);
            NTSTATUS closed = ZwClose(workers[index]);

            if (!status)
                status = waited ? waited : closed ? closed : worker_results[index];
        }
    }
    if (!status && (test_mutex.count != 1 || test_mutex.owner ||
                    test_mutex.contention != 2 || workers_inside ||
                    KeReadStateEvent(&test_mutex.event)))
        status = 0xc001080d;
    return status;
}

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
}
static void (*volatile relocation_anchor)(DRIVER_OBJECT *) = unload;

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    KIRQL initial_irql;
    NTSTATUS status = 0;

    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload)
        return 0xc0010800;
    KeInitializeEvent(&test_mutex.event, 1, 0);
    if (test_mutex.count != 1 || test_mutex.owner || test_mutex.contention)
        return 0xc0010801;
    if (KeReadStateEvent(&test_mutex.event) ||
        KeSetEvent(&test_mutex.event, 0, 0) != 0 ||
        KeReadStateEvent(&test_mutex.event) != 1 ||
        KeClearEvent(&test_mutex.event) != 1 ||
        KeReadStateEvent(&test_mutex.event))
        return 0xc0010806;

    initial_irql = KeGetCurrentIrql();
    KeEnterCriticalRegion();
    if (!KeAreApcsDisabled())
        status = 0xc0010802;
    ExAcquireFastMutexUnsafe(&test_mutex);
    if (KeGetCurrentIrql() != initial_irql || test_mutex.count != 0 ||
        test_mutex.owner != KeGetCurrentThread())
        status = 0xc0010803;
    ExReleaseFastMutexUnsafe(&test_mutex);
    if (KeGetCurrentIrql() != initial_irql || test_mutex.count != 1 ||
        test_mutex.owner || !KeAreApcsDisabled())
        status = 0xc0010804;
    KeLeaveCriticalRegion();
    if (KeAreApcsDisabled())
        status = 0xc0010805;
    return status ? status : check_contended_mutex();
}
