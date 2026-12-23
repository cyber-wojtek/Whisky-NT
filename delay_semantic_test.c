#include <stdint.h>

typedef int32_t NTSTATUS;

struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
};

struct event {
    uint8_t opaque[0x18];
} __attribute__((aligned(8)));

__declspec(dllimport) void KeInitializeEvent(struct event *, uint8_t, uint8_t);
__declspec(dllimport) int32_t KeSetEvent(struct event *, int32_t, uint8_t);
__declspec(dllimport) int32_t KeResetEvent(struct event *);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    struct event *, int32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(
    uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) uint64_t KeQueryInterruptTimePrecise(uint64_t *);
__declspec(dllimport) void KeQuerySystemTimePrecise(int64_t *);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) uint8_t KeAlertThread(void *, uint8_t);
__declspec(dllimport) uint8_t KeTestAlertThread(uint8_t);
__declspec(dllimport) void KeInitializeApc(
    void *, void *, uint8_t, void *, void *, void *, uint8_t, void *);
__declspec(dllimport) uint8_t KeInsertQueueApc(void *, void *, void *, int32_t);
__declspec(dllimport) uint8_t KeRemoveQueueApc(void *);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(
    void **, uint32_t, void *, void *, void *, void (*)(void *), void *);
__declspec(dllimport) NTSTATUS PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(
    void *, uint8_t, const int64_t *);
__declspec(dllimport) NTSTATUS ZwClose(void *);

static struct event start_alert;
static struct event *volatile relocation = &start_alert;
static volatile uint8_t apc_called;

static void apc_kernel(void *apc, void **routine, void **context,
                       void **argument1, void **argument2)
{
    (void)apc;
    (void)routine;
    (void)context;
    (void)argument1;
    (void)argument2;
    apc_called = 1;
}

static void apc_user(void *context, void *argument1, void *argument2)
{
    (void)context;
    (void)argument1;
    (void)argument2;
    apc_called = 1;
}

static void alert_worker(void *thread)
{
    const int64_t separation = -500000;
    NTSTATUS status = KeWaitForSingleObject(&start_alert, 0, 0, 0, 0);

    if (!status)
        status = KeDelayExecutionThread(0, 0, &separation);
    if (!status && KeAlertThread(thread, 0))
        status = (NTSTATUS)0xc0010701;
    PsTerminateSystemThread(status);
}

static void unload(struct driver_object *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(struct driver_object *driver, void *registry_path)
{
    const int64_t poll = 0;
    const int64_t relative = -50000;
    const int64_t alert_deadline = -30000000;
    struct event event;
    uint64_t apc[0x58 / sizeof(uint64_t)];
    uint64_t counter, start;
    int64_t absolute, observed;
    NTSTATUS status;
    uint8_t previous_irql;
    void *thread_handle = 0;
    void *thread = KeGetCurrentThread();

    (void)registry_path;
    if (relocation != &start_alert || !thread)
        return (NTSTATUS)0xc0010710;
    for (uint8_t type = 0; type <= 1; ++type) {
        KeInitializeEvent(&event, type, 1);
        previous_irql = KfRaiseIrql(2);
        int32_t previous_state = KeResetEvent(&event);
        KeLowerIrql(previous_irql);
        if (previous_state != 1 || KeResetEvent(&event) != 0 ||
            KeWaitForSingleObject(&event, 0, 0, 0, &poll) != 0x102 ||
            KeSetEvent(&event, 0, 0) != 0 || KeResetEvent(&event) != 1)
            return (NTSTATUS)0xc0010711;
    }
    if (KeDelayExecutionThread(0, 0, &poll) ||
        KeDelayExecutionThread(2, 0, &poll) != (NTSTATUS)0xc000000d ||
        KeDelayExecutionThread(0, 0, 0) != (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0010712;
    previous_irql = KfRaiseIrql(2);
    status = KeDelayExecutionThread(0, 0, &relative);
    KeLowerIrql(previous_irql);
    if (status != (NTSTATUS)0xc0000184)
        return (NTSTATUS)0xc0010713;

    start = KeQueryInterruptTimePrecise(&counter);
    if (KeDelayExecutionThread(0, 0, &relative) ||
        KeQueryInterruptTimePrecise(&counter) - start < (uint64_t)-relative)
        return (NTSTATUS)0xc0010714;
    KeQuerySystemTimePrecise(&absolute);
    absolute += 50000;
    if (KeDelayExecutionThread(0, 0, &absolute))
        return (NTSTATUS)0xc0010715;
    KeQuerySystemTimePrecise(&observed);
    if (observed < absolute || KeDelayExecutionThread(0, 0, &absolute))
        return (NTSTATUS)0xc0010716;
    status = KeDelayExecutionThread(1, 0, &poll);
    if (status != 0 && status != (NTSTATUS)0x40000024)
        return (NTSTATUS)0xc0010717;
    if (KeAlertThread(thread, 1) ||
        KeDelayExecutionThread(1, 0, &relative) ||
        KeDelayExecutionThread(1, 1, &poll) != 0x101 ||
        KeTestAlertThread(1))
        return (NTSTATUS)0xc0010718;

    KeInitializeApc(apc, thread, 0, apc_kernel, 0, apc_user, 1, 0);
    if (!KeInsertQueueApc(apc, 0, 0, 0))
        return (NTSTATUS)0xc001071a;
    status = KeDelayExecutionThread(1, 1, &relative);
    if (!KeRemoveQueueApc(apc) || status != 0xc0 || apc_called)
        return (NTSTATUS)0xc001071b;

    KeInitializeEvent(&start_alert, 0, 0);
    status = PsCreateSystemThread(&thread_handle, 0x100000, 0, 0, 0,
                                  alert_worker, thread);
    if (status)
        return status;
    KeSetEvent(&start_alert, 0, 0);
    status = KeDelayExecutionThread(1, 1, &alert_deadline);
    NTSTATUS wait_status = ZwWaitForSingleObject(thread_handle, 0, 0);
    NTSTATUS close_status = ZwClose(thread_handle);
    if (status != 0x101 || wait_status || close_status || KeTestAlertThread(0))
        return (NTSTATUS)0xc0010719;
    driver->unload = unload;
    return 0;
}
