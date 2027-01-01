/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
typedef struct { NTSTATUS status; uintptr_t information; } IO_STATUS_BLOCK;
typedef void (*POWER_COMPLETION)(void *, uint8_t, uint32_t, void *, IO_STATUS_BLOCK *);
typedef NTSTATUS (*DISPATCH)(void *, void *);

#define PENDING 0x103
#define CANCELLED ((NTSTATUS)0xc0000120)
#define UNSUPPORTED ((NTSTATUS)0xc00000bb)
#define INVALID_DEVICE_REQUEST ((NTSTATUS)0xc0000010)
#define INVALID_PARAMETER_2 ((NTSTATUS)0xc00000f0)
#define INSUFFICIENT_RESOURCES ((NTSTATUS)0xc000009a)

__declspec(dllimport) NTSTATUS IoReportDetectedDevice(void *, uint32_t, uint32_t,
    uint32_t, void *, void *, uint8_t, void **);
__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t,
    uint32_t, uint8_t, void **);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *, void *);
__declspec(dllimport) void IoDetachDevice(void *);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) NTSTATUS PoRequestPowerIrp(void *, uint8_t, uint32_t,
    POWER_COMPLETION, void *, void **);
__declspec(dllimport) uint8_t PoGetSystemWake(void *);
__declspec(dllimport) void PoSetSystemWake(void *);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **, uint32_t, void *,
    void *, void *, void (*)(void *), void *);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(void *, uint8_t,
    const int64_t *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) NTSTATUS PoFxRegisterDevice(void *, const void *, void **);
__declspec(dllimport) void PoFxUnregisterDevice(void *);
__declspec(dllimport) void IofCompleteRequest(void *, uint8_t);
__declspec(dllimport) uint8_t IoCancelIrp(void *);
__declspec(dllimport) void IoAcquireCancelSpinLock(uint8_t *);
__declspec(dllimport) void IoReleaseCancelSpinLock(uint8_t);
__declspec(dllimport) uint8_t KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t,
    uint8_t, const int64_t *);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) void *KeGetCurrentThread(void);

struct driver_prefix {
    uint8_t reserved[0x68];
    void (*unload)(void *);
    DISPATCH dispatch[28];
};

struct fx_idle_state {
    uint64_t transition_latency;
    uint64_t residency_requirement;
    uint32_t nominal_power;
};

struct fx_component {
    uint8_t id[16];
    uint32_t idle_count;
    uint32_t deepest_wake;
    const struct fx_idle_state *states;
};

struct fx_device_v1 {
    uint32_t version, component_count;
    void *callbacks[6];
    void *context;
    struct fx_component component;
};

struct check {
    void *device;
    uint8_t minor;
    uint32_t state;
    NTSTATUS status;
    uintptr_t information;
    volatile uint32_t calls;
    uint8_t irql;
};

__declspec(dllimport) uint8_t PoQueryWatchdogTime(void *, uint32_t *);
static void *pdo, *top, *lower, *owner_thread, *fx_handle;
static void *fx_packet, *fx_context;
static void *volatile held;
static volatile uint32_t dispatches, errors;
static volatile uint8_t require_worker, pause, report_callback;
static _Alignas(8) uint8_t event[24], submit_event[24];
static const int64_t timeout = -40000000;

static void fail_at(uint32_t step)
{
    uint32_t clear = 0;
    __atomic_compare_exchange_n(&errors, &clear, step, 0,
                                __ATOMIC_RELAXED, __ATOMIC_RELAXED);
}

static void completion(void *device, uint8_t minor, uint32_t state,
                       void *context, IO_STATUS_BLOCK *iosb)
{
    struct check *check = context;

    if (device != check->device || minor != check->minor ||
        state != check->state || iosb->status != check->status ||
        iosb->information != check->information ||
        KeGetCurrentIrql() != check->irql)
        fail_at(1);
    __atomic_add_fetch(&check->calls, 1, __ATOMIC_RELEASE);
    if (report_callback)
        KeSetEvent(event, 0, 0);
}

static void complete(void *irp, NTSTATUS status, uintptr_t information)
{
    IO_STATUS_BLOCK *iosb = (void *)((uint8_t *)irp + 0x30);

    iosb->status = status;
    iosb->information = information;
    IofCompleteRequest(irp, 0);
}

static void cancel(void *device, void *irp)
{
    uint8_t old_irql = *((uint8_t *)irp + 0x45);

    if (device != top || KeGetCurrentIrql() != 2 || !PoGetSystemWake(irp))
        fail_at(2);
    IoReleaseCancelSpinLock(old_irql);
    __atomic_store_n(&held, 0, __ATOMIC_RELEASE);
    complete(irp, CANCELLED, 0);
}

static NTSTATUS power(void *device, void *irp)
{
    uint8_t *base = irp;
    uint8_t *stack = *(uint8_t **)(base + 0xb8);
    uint8_t count = base[0x42];
    uint8_t *reserved = base + 0xd0 + (count - 1) * 0x48;
    uint8_t *data = *(uint8_t **)(reserved + 0x40);
    uint8_t minor = stack[1];
    uint32_t state = *(uint32_t *)(stack + (minor ? 0x18 : 8));
    uint8_t old_irql;

    if (device != top || stack[0] != 0x16 ||
        base[0x43] != count - 1 || reserved != stack + 0x48 ||
        !data || *(void **)(data + 0x10) != irp ||
        *(void **)(data + 0x18) != pdo || *(void **)(data + 0x20) != top ||
        data[0xb8] != minor || *(uint32_t *)(data + 0xbc) != !!minor ||
        *(uint32_t *)(data + 0xc0) != state ||
        (minor && *(void **)(data + 0x28) != top) ||
        *(void **)(data + 0xe8) != pdo ||
        ((IO_STATUS_BLOCK *)(base + 0x30))->status != UNSUPPORTED)
        fail_at(3);

    if (minor ? (!data[0xc4] || !*(uint64_t *)(data + 0x30) ||
                 *(uint64_t *)(data + 0x50) - *(uint64_t *)(data + 0x30) !=
                     UINT64_C(6000000000)) :
                (data[0xc4] || *(uint64_t *)(data + 0x30)))
        fail_at(25);
    if (minor) {
        uint32_t seconds = UINT32_MAX;
        if (!PoQueryWatchdogTime(pdo, &seconds) || seconds > 600)
            fail_at(26);
    }
    if (fx_handle && minor == 2 &&
        (irp != fx_packet || data != fx_context ||
         *(void **)(data + 0xc8) != fx_handle))
        fail_at(23);
    if (PoGetSystemWake(irp))
        fail_at(21);
    PoSetSystemWake(irp);
    if (PoGetSystemWake(irp) != !minor)
        fail_at(22);
    if (require_worker && (KeGetCurrentIrql() ||
            KeGetCurrentThread() == owner_thread || !(stack[3] & 1)))
        fail_at(4);
    __atomic_add_fetch(&dispatches, 1, __ATOMIC_RELEASE);
    if (!pause) {
        complete(irp, 0, (uintptr_t)0x1122334455667788ULL);
        return 0;
    }
    stack[3] |= 1;
    IoAcquireCancelSpinLock(&old_irql);
    if (base[0x44]) {
        IoReleaseCancelSpinLock(old_irql);
        complete(irp, CANCELLED, 0);
        return CANCELLED;
    }
    __atomic_store_n(&held, irp, __ATOMIC_RELEASE);
    __atomic_store_n((void **)(base + 0x68), cancel, __ATOMIC_RELEASE);
    IoReleaseCancelSpinLock(old_irql);
    return PENDING;
}

struct submission {
    struct check request;
    NTSTATUS status;
};

static void submit(void *context)
{
    struct submission *submission = context;

    submission->status = KeWaitForSingleObject(submit_event, 0, 0, 0, &timeout);
    if (!submission->status)
        submission->status = PoRequestPowerIrp(pdo, submission->request.minor,
            submission->request.state, completion, &submission->request, 0);
}

static NTSTATUS submit_concurrently(struct submission requests[2])
{
    void *thread[2];
    unsigned int started;
    NTSTATUS status, result = 0;

    KeInitializeEvent(submit_event, 0, 0);
    for (started = 0; started < 2; ++started) {
        status = PsCreateSystemThread(&thread[started], 0x100000, 0, 0, 0,
                                      submit, &requests[started]);
        if (status) {
            result = status;
            break;
        }
    }
    KeSetEvent(submit_event, 0, 0);
    for (unsigned int index = 0; index < started; ++index) {
        status = ZwWaitForSingleObject(thread[index], 0, &timeout);
        if (status || requests[index].status != PENDING)
            result = status ? status : requests[index].status;
        ZwClose(thread[index]);
    }
    return result;
}

static NTSTATUS test_fx_reservation(uintptr_t information)
{
    static const struct fx_idle_state idle[] = { { 0, 0, 0 } };
    static const struct fx_device_v1 description = {
        .version = 1, .component_count = 1,
        .component = { .idle_count = 1, .states = idle },
    };
    struct check checks[4];
    void *output = 0;
    uint32_t initial_dispatches = dispatches;
    NTSTATUS status;

    status = PoFxRegisterDevice(pdo, &description, &fx_handle);
    if (status || !fx_handle)
        return status ? status : (NTSTATUS)0xc0030424;
    fx_packet = *(void **)((uint8_t *)fx_handle + 0x10);
    fx_context = *(void **)((uint8_t *)fx_handle + 0x18);
    if (!fx_packet || !fx_context)
        return (NTSTATUS)0xc0030425;

    pause = 1;
    for (unsigned int index = 0; index < 3; ++index) {
        checks[index] = (struct check){ pdo, 2, index + 1, 0, information, 0, 0 };
        output = (void *)1;
        if (PoRequestPowerIrp(pdo, 2, index + 1, completion, &checks[index], &output) != PENDING ||
            output != (index ? 0 : fx_packet) || dispatches != initial_dispatches + 1 ||
            held != fx_packet || errors)
            return (NTSTATUS)(0xc0030426U + index);
    }
    checks[3] = (struct check){ pdo, 2, 4, 0, information, 0, 0 };
    output = (void *)1;
    if (PoRequestPowerIrp(pdo, 2, 4, completion, &checks[3], &output) !=
        INSUFFICIENT_RESOURCES || output || checks[3].calls)
        return (NTSTATUS)0xc0030429;

    pause = 0;
    __atomic_store_n(&held, 0, __ATOMIC_RELEASE);
    __atomic_exchange_n((void **)((uint8_t *)fx_packet + 0x68), 0, __ATOMIC_ACQ_REL);
    complete(fx_packet, 0, information);
    if (checks[0].calls != 1 || checks[1].calls != 1 || checks[2].calls != 1 ||
        checks[3].calls || dispatches != initial_dispatches + 3 || errors)
        return (NTSTATUS)0xc003042a;
    PoFxUnregisterDevice(fx_handle);
    fx_handle = 0;
    return 0;
}

static void unload(void *driver)
{
    (void)driver;
    if (fx_handle)
        PoFxUnregisterDevice(fx_handle);
    if (lower)
        IoDetachDevice(lower);
    if (top)
        IoDeleteDevice(top);
    if (pdo)
        IoDeleteDevice(pdo);
}

static void (*volatile exit_callback)(void *) = unload;

static NTSTATUS fail(uint32_t step)
{
    return (NTSTATUS)(0xc0030400U + step);
}

NTSTATUS DriverEntry(void *driver, void *path)
{
    struct driver_prefix *header = driver;
    void *output = (void *)1;
    const uintptr_t information = (uintptr_t)0x1122334455667788ULL;
    struct check inline_set, first, wake, deferred, no_op;
    struct submission concurrent[2];
    void *packet;
    uint8_t old_irql;
    NTSTATUS status;
    (void)path;

    header->unload = exit_callback;
    header->dispatch[0x16] = power;
    status = IoCreateDevice(driver, 0, 0, 4, 0, 0, &top);
    if (status)
        return fail(5);
    status = PoRequestPowerIrp(top, 2, 1, 0, 0, &output);
    if (status != INVALID_DEVICE_REQUEST || output)
        return fail(6);
    status = IoReportDetectedDevice(driver, 0, 0, 0, 0, 0, 0, &pdo);
    if (status)
        return fail(7);
    lower = IoAttachDeviceToDeviceStack(top, pdo);
    if (lower != pdo)
        return fail(8);
    *(uint32_t *)((uint8_t *)top + 0x30) &= ~0x80U;
    owner_thread = KeGetCurrentThread();
    uint32_t seconds = UINT32_MAX;
    if (PoQueryWatchdogTime(pdo, &seconds) || seconds != UINT32_MAX)
        return fail(27);

    output = (void *)1;
    if (PoRequestPowerIrp(pdo, 1, 1, 0, 0, &output) != INVALID_PARAMETER_2 || output)
        return fail(9);

    /* A stack too deep to admit the extra owner slot allocates no packet. */
    uint8_t original_count = *((uint8_t *)top + 0x4c);
    *((uint8_t *)top + 0x4c) = 127;
    output = (void *)1;
    status = PoRequestPowerIrp(pdo, 2, 1, 0, 0, &output);
    *((uint8_t *)top + 0x4c) = original_count;
    if (status != INSUFFICIENT_RESOURCES || output || dispatches)
        return fail(10);

    inline_set = (struct check){ pdo, 2, 4, 0, information, 0, 0 };
    if (PoRequestPowerIrp(pdo, 2, 4, completion, &inline_set, 0) != PENDING ||
        inline_set.calls != 1 || dispatches != 1 || errors)
        return fail(11);

    if (PoQueryWatchdogTime(pdo, &seconds) || seconds != UINT32_MAX)
        return fail(28);
    first = (struct check){ pdo, 3, 3, 0, information, 0, 0 };
    concurrent[0].request = (struct check){ pdo, 2, 1, 0, information, 0, 0 };
    concurrent[1].request = (struct check){ pdo, 3, 4, 0, information, 0, 0 };
    pause = 1;
    if (PoRequestPowerIrp(pdo, 3, 3, completion, &first, 0) != PENDING ||
        !held || first.calls || dispatches != 2)
        return fail(12);
    if (submit_concurrently(concurrent) ||
        concurrent[0].request.calls || concurrent[1].request.calls || dispatches != 2)
        return fail(13);
    if (!PoQueryWatchdogTime(pdo, &seconds) || seconds > 600)
        fail_at(29);
    pause = 0;
    packet = __atomic_exchange_n(&held, 0, __ATOMIC_ACQ_REL);
    __atomic_exchange_n((void **)((uint8_t *)packet + 0x68), 0, __ATOMIC_ACQ_REL);
    complete(packet, 0, information);
    if (first.calls != 1 || concurrent[0].request.calls != 1 ||
        concurrent[1].request.calls != 1 || dispatches != 4 || errors)
        return fail(14);

    pause = 1;
    wake = (struct check){ pdo, 0, 3, CANCELLED, 0, 0, 0 };
    if (PoRequestPowerIrp(pdo, 0, 3, completion, &wake, &output) != PENDING ||
        !held || output != held || !IoCancelIrp(output) || wake.calls != 1 ||
        held || errors)
        return fail(15);

    pause = 0;
    require_worker = 1;
    report_callback = 1;
    *(uint32_t *)((uint8_t *)top + 0x30) |= 0x2000U;
    deferred = (struct check){ pdo, 3, 4, 0, information, 0, 0 };
    KeInitializeEvent(event, 0, 0);
    old_irql = KeRaiseIrqlToDpcLevel();
    status = PoRequestPowerIrp(pdo, 3, 4, completion, &deferred, 0);
    KeLowerIrql(old_irql);
    if (status != PENDING || KeWaitForSingleObject(event, 0, 0, 0, &timeout) ||
        deferred.calls != 1 || errors)
        return fail(16);

    require_worker = report_callback = 0;
    no_op = (struct check){ pdo, 2, 1, 0, 0, 0, 0 };
    uint32_t old_dispatches = dispatches;
    *(uint32_t *)((uint8_t *)top + 0x30) |= 0x8000U;
    status = PoRequestPowerIrp(pdo, 2, 1, completion, &no_op, 0);
    *(uint32_t *)((uint8_t *)top + 0x30) &= ~0x8000U;
    if (status != PENDING || no_op.calls != 1 || dispatches != old_dispatches || errors)
        return fail(19);

    status = test_fx_reservation(information);
    if (status)
        return status;

    report_callback = 1;
    pause = 1;
    wake.calls = 0;
    KeInitializeEvent(event, 0, 0);
    if (PoRequestPowerIrp(pdo, 0, 3, completion, &wake, &output) != PENDING ||
        !held || output != held)
        return fail(17);
    IoDeleteDevice(pdo);
    pdo = 0;
    if (KeWaitForSingleObject(event, 0, 0, 0, &timeout) ||
        wake.calls != 1 || held || errors)
        return fail(18);
    return 0;
}
