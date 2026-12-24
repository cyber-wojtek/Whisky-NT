/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
__declspec(dllimport) NTSTATUS RtlRegisterFeatureConfigurationChangeNotification(
    void (*)(void *), void *, const uint64_t *, void **);
__declspec(dllimport) void RtlUnregisterFeatureConfigurationChangeNotification(void *);
__declspec(dllimport) uint64_t RtlQueryFeatureConfigurationChangeStamp(void);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(int8_t, uint8_t, const int64_t *);
__declspec(dllimport) uint8_t KeGetCurrentIrql(void);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) uint8_t ExGetPreviousMode(void);

struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t count, reserved;
    uintptr_t information[15];
};
struct exception_pointers { struct exception_record *record; void *context; };
static unsigned int expected_write;
static uintptr_t expected_address;
static unsigned int faults;

static int access_filter(struct exception_pointers *p)
{
    struct exception_record *r = p->record;

    if (r->code != 0xc0000005 || r->count != 2 ||
        r->information[0] != expected_write ||
        r->information[1] != expected_address)
        return 0;
    ++faults;
    return 1;
}

struct callback_state {
    volatile int32_t started;
    volatile int32_t finished;
    volatile int32_t errors;
    void *caller;
    uint8_t nested;
};
static struct callback_state matching, omitted, asynchronous, draining;
static void *unload_registration;

static int32_t read_count(volatile int32_t *p)
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
static void delay(void)
{
    const int64_t interval = -10000;
    KeDelayExecutionThread(0, 0, &interval);
}
static int wait_started(struct callback_state *state)
{
    for (unsigned int i = 0; i < 3000; ++i) {
        if (read_count(&state->started))
            return 1;
        delay();
    }
    return 0;
}
static void quiet_callback(void *parameter)
{
    struct callback_state *state = parameter;
    __atomic_add_fetch(&state->started, 1, __ATOMIC_RELEASE);
}
static void callback(void *parameter)
{
    struct callback_state *state = parameter;
    uint64_t stamp = RtlQueryFeatureConfigurationChangeStamp();
    void *thread = KeGetCurrentThread();
    void *nested = 0;

    if (!thread || thread == state->caller || KeGetCurrentIrql() || ExGetPreviousMode())
        __atomic_add_fetch(&state->errors, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&state->started, 1, __ATOMIC_RELEASE);
    if (state->nested) {
        if (RtlRegisterFeatureConfigurationChangeNotification(
                quiet_callback, &matching, &stamp, &nested))
            __atomic_add_fetch(&state->errors, 1, __ATOMIC_RELEASE);
        else
            RtlUnregisterFeatureConfigurationChangeNotification(nested);
    }
    for (unsigned int i = 0; i < 30; ++i)
        delay();
    if (thread != KeGetCurrentThread() || KeGetCurrentIrql() || ExGetPreviousMode())
        __atomic_add_fetch(&state->errors, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&state->finished, 1, __ATOMIC_RELEASE);
}
static void unload(void *driver)
{
    (void)driver;
    if (unload_registration) {
        RtlUnregisterFeatureConfigurationChangeNotification(unload_registration);
        unload_registration = 0;
    }
}
static void (*volatile unload_pointer)(void *) = unload;

NTSTATUS DriverEntry(void *driver, void *registry)
{
    uint64_t stamp = RtlQueryFeatureConfigurationChangeStamp();
    uint64_t stale = stamp ^ 1;
    void *match = 0, *none = 0, *async = 0, *drain = 0;
    void *sentinel = (void *)(uintptr_t)0x1234;
    NTSTATUS result = 0;
    (void)registry;

    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_pointer;
    {
        uint8_t *thread;
        uint8_t saved_mode;
        uint8_t kernel_mode, user_mode;

        __asm__ volatile("movq %%gs:0x188, %0" : "=r"(thread));
        saved_mode = thread[0x232];
        thread[0x232] = 0;
        kernel_mode = ExGetPreviousMode();
        thread[0x232] = 1;
        user_mode = ExGetPreviousMode();
        thread[0x232] = saved_mode;
        if (kernel_mode != 0 || user_mode != 1)
            return (NTSTATUS)0xe04f000a;
    }
    asynchronous.caller = draining.caller = KeGetCurrentThread();
    asynchronous.nested = 1;
    if (RtlRegisterFeatureConfigurationChangeNotification(
            quiet_callback, &matching, &stamp, &match) || !match ||
        RtlRegisterFeatureConfigurationChangeNotification(
            quiet_callback, &omitted, 0, &none) || !none)
        { result = (NTSTATUS)0xe04f0001; goto cleanup; }
    if (*(void **)((uint8_t *)match + 0x50) != (void *)quiet_callback ||
        *(void **)((uint8_t *)match + 0x48) != &matching ||
        *(uint32_t *)((uint8_t *)match + 0x3c) != 4 ||
        *(uint64_t *)((uint8_t *)match + 0x58))
        { result = (NTSTATUS)0xe04f0002; goto cleanup; }
    if (RtlRegisterFeatureConfigurationChangeNotification(
            callback, &asynchronous, &stale, &async) || !async ||
        !wait_started(&asynchronous))
        { result = (NTSTATUS)0xe04f0003; goto cleanup; }
    RtlUnregisterFeatureConfigurationChangeNotification(async);
    async = 0;
    if (read_count(&asynchronous.started) != 1 ||
        read_count(&asynchronous.finished) != 1 || read_count(&asynchronous.errors))
        { result = (NTSTATUS)0xe04f0004; goto cleanup; }
    if (RtlRegisterFeatureConfigurationChangeNotification(
            callback, &draining, &stale, &drain) || !wait_started(&draining))
        { result = (NTSTATUS)0xe04f0005; goto cleanup; }
    RtlUnregisterFeatureConfigurationChangeNotification(drain);
    drain = 0;
    if (read_count(&draining.finished) != 1 || read_count(&draining.errors) ||
        read_count(&matching.started) || read_count(&omitted.started))
        { result = (NTSTATUS)0xe04f0006; goto cleanup; }
    for (unsigned int i = 0; i < 16; ++i) {
        struct callback_state queued = {0};
        void *queued_handle = 0;

        queued.caller = KeGetCurrentThread();
        if (RtlRegisterFeatureConfigurationChangeNotification(
                callback, &queued, &stale, &queued_handle))
            { result = (NTSTATUS)0xe04f000b; goto cleanup; }
        RtlUnregisterFeatureConfigurationChangeNotification(queued_handle);
        if (read_count(&queued.started) != 1 ||
            read_count(&queued.finished) != 1 || read_count(&queued.errors))
            { result = (NTSTATUS)0xe04f000c; goto cleanup; }
    }
    expected_write = 0;
    expected_address = 1;
    __try {
        RtlRegisterFeatureConfigurationChangeNotification(
            quiet_callback, &matching, (const uint64_t *)(uintptr_t)1, &sentinel);
    } __except(access_filter(_exception_info())) { }
    if (faults != 1 || sentinel != (void *)(uintptr_t)0x1234)
        { result = (NTSTATUS)0xe04f0007; goto cleanup; }
    expected_write = 1;
    expected_address = 0;
    __try {
        RtlRegisterFeatureConfigurationChangeNotification(quiet_callback, &matching, 0, 0);
    } __except(access_filter(_exception_info())) { }
    if (faults != 2)
        { result = (NTSTATUS)0xe04f0008; goto cleanup; }
    /* DriverUnload owns this registration. Faulting calls above also remain
     * linked in the target and are retired by image teardown. */
    if (RtlRegisterFeatureConfigurationChangeNotification(
            quiet_callback, &matching, &stamp, &unload_registration))
        result = (NTSTATUS)0xe04f0009;
cleanup:
    if (drain) RtlUnregisterFeatureConfigurationChangeNotification(drain);
    if (async) RtlUnregisterFeatureConfigurationChangeNotification(async);
    if (none) RtlUnregisterFeatureConfigurationChangeNotification(none);
    if (match) RtlUnregisterFeatureConfigurationChangeNotification(match);
    return result;
}
