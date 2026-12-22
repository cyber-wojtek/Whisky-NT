// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
struct idle_state { uint64_t latency, residency; uint32_t power; };
struct component {
    uint8_t id[16];
    uint64_t flags;
    uint32_t wake_state, state_count;
    struct idle_state *states;
    uint32_t provider_count;
    uint32_t *providers;
};
struct device_v2 {
    uint32_t version;
    uint64_t flags;
    void (*active)(void *, uint32_t);
    void (*idle)(void *, uint32_t);
    void (*state)(void *, uint32_t, uint32_t);
    void (*required)(void *);
    void (*not_required)(void *);
    void *power_control;
    void *context;
    uint32_t count;
    struct component components[3];
};
struct component_v1 {
    uint8_t id[16]; uint32_t count, wake_state; struct idle_state *states;
};
struct device_v1 {
    uint32_t version, count;
    void *active, *idle, *state, *required, *not_required, *power_control, *context;
    struct component_v1 components[1];
};
struct device_v3 {
    uint32_t version;
    uint64_t flags;
    void *active, *idle, *state, *required, *not_required, *power_control;
    void *directed_up, *directed_down;
    uint32_t directed_timeout;
    void *context;
    uint32_t count;
    struct component components[1];
};
__declspec(dllimport) NTSTATUS IoReportDetectedDevice(void *, uint32_t, uint32_t, uint32_t, void *, void *, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) NTSTATUS PoFxRegisterDevice(void *, void *, void **);
__declspec(dllimport) void PoFxUnregisterDevice(void *);
__declspec(dllimport) void PoFxStartDevicePowerManagement(void *);
__declspec(dllimport) void PoFxActivateComponent(void *, uint32_t, uint32_t);
__declspec(dllimport) void PoFxIdleComponent(void *, uint32_t, uint32_t);
__declspec(dllimport) void PoFxCompleteIdleCondition(void *, uint32_t);
__declspec(dllimport) void PoFxCompleteIdleState(void *, uint32_t);
__declspec(dllimport) void PoFxCompleteDevicePowerNotRequired(void *);
__declspec(dllimport) void PoFxReportDevicePoweredOn(void *);
__declspec(dllimport) void PoFxSetComponentResidency(void *, uint32_t, uint64_t);
__declspec(dllimport) void PoFxSetComponentLatency(void *, uint32_t, uint64_t);
__declspec(dllimport) void PoFxSetDeviceIdleTimeout(void *, uint64_t);
__declspec(dllimport) void *KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
static void *handle;
static uint32_t active_calls[3], idle_calls[3], state_calls[3], last_state[3];
static uint32_t required_calls, not_required_calls, errors;
static uint32_t delayed_idle, pending_idle;
static _Alignas(8) uint8_t event[0x18];
static uint64_t marker;
static void unload(void *driver) {(void)driver;}
static void (*volatile relocation_anchor)(void *) = unload;
static void active(void *context, uint32_t index)
{
    if (context != &marker || index >= 3)
        errors = 1;
    else
        ++active_calls[index];
}
static void idle(void *context, uint32_t index)
{
    if (context != &marker || index >= 3)
        errors = 2;
    else {
        ++idle_calls[index];
        if (delayed_idle)
            pending_idle |= 1U << index;
        else
            PoFxCompleteIdleCondition(handle, index);
    }
}
static void state(void *context, uint32_t index, uint32_t target)
{
    if (context != &marker || index >= 3)
        errors = 3;
    else {
        ++state_calls[index];
        last_state[index] = target;
        PoFxCompleteIdleState(handle, index);
    }
}
static void required(void *context)
{
    if (context != &marker)
        errors = 4;
    ++required_calls;
    PoFxReportDevicePoweredOn(handle);
}
static void not_required(void *context)
{
    if (context != &marker)
        errors = 5;
    ++not_required_calls;
    PoFxCompleteDevicePowerNotRequired(handle);
}
static void delay(void)
{
    int64_t timeout = -10000;
    KeWaitForSingleObject(event, 0, 0, 0, &timeout);
}
NTSTATUS DriverEntry(void *driver, void *registry)
{
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020800;
    void *pdo = 0;
    if (IoReportDetectedDevice(driver, 0, 0, 0x71, 0, 0, 0, &pdo))
        return (NTSTATUS)0xc0020801;
    KeInitializeEvent(event, 0, 0);
    struct idle_state states[2] = {{0,0,0}, {100,100,10}};
    struct device_v2 description = {0};
    description.version = 2;
    description.count = 1;
    description.active = active;
    description.idle = idle;
    description.state = state;
    description.required = required;
    description.not_required = not_required;
    description.context = &marker;
    description.components[0].states = states;
    description.components[0].state_count = 2;
    description.components[0].wake_state = 1;
    NTSTATUS status = 0;
    void *output = (void *)(uintptr_t)0x1234;
    description.version = 4;
    if (PoFxRegisterDevice(pdo, &description, &output) != (NTSTATUS)0xc000000d ||
        output != (void *)(uintptr_t)0x1234)
        status = (NTSTATUS)0xc0020802;
    description.version = 2;
    description.components[0].state_count = 0;
    if (!status && (PoFxRegisterDevice(pdo, &description, &output) != (NTSTATUS)0xc000000d || output))
        status = (NTSTATUS)0xc0020803;
    description.components[0].state_count = 2;
    uint32_t self = 0;
    description.components[0].provider_count = 1;
    description.components[0].providers = &self;
    if (!status && PoFxRegisterDevice(pdo, &description, &output) != (NTSTATUS)0xc000000d)
        status = (NTSTATUS)0xc0020804;
    description.components[0].provider_count = 0;
    if (!status && PoFxRegisterDevice(pdo, &description, &handle))
        status = (NTSTATUS)0xc0020805;
    if (!status) {
        if (active_calls[0] || idle_calls[0])
            status = (NTSTATUS)0xc0020806;
        PoFxActivateComponent(handle, 0, 1);
        PoFxStartDevicePowerManagement(handle);
        if (idle_calls[0] || active_calls[0])
            status = (NTSTATUS)0xc0020807;
        PoFxIdleComponent(handle, 0, 0);
        if (idle_calls[0] != 1 || not_required_calls != 1)
            status = (NTSTATUS)0xc0020808;
        PoFxActivateComponent(handle, 0, 1);
        if (required_calls != 1 || active_calls[0] != 1)
            status = (NTSTATUS)0xc0020809;
        PoFxSetComponentResidency(handle, 0, 1000);
        PoFxIdleComponent(handle, 0, 0);
        if (last_state[0] != 1 || state_calls[0] != 1)
            status = (NTSTATUS)0xc002080a;
        PoFxActivateComponent(handle, 0, 1);
        if (last_state[0] || state_calls[0] != 2 || active_calls[0] != 2)
            status = (NTSTATUS)0xc002080b;
        delayed_idle = 1;
        PoFxIdleComponent(handle, 0, 0);
        if (pending_idle != 1)
            status = (NTSTATUS)0xc002080c;
        uint32_t previous = active_calls[0];
        PoFxActivateComponent(handle, 0, 0);
        if (active_calls[0] != previous)
            status = (NTSTATUS)0xc002080d;
        delayed_idle = 0;
        PoFxCompleteIdleCondition(handle, 0);
        pending_idle = 0;
        if (active_calls[0] != previous + 1)
            status = (NTSTATUS)0xc002080e;
        PoFxIdleComponent(handle, 0, 2);
        for (unsigned retry = 0; retry < 2000 && last_state[0] != 1; ++retry)
            delay();
        if (last_state[0] != 1)
            status = (NTSTATUS)0xc002080f;
        PoFxUnregisterDevice(handle);
        handle = 0;
    }
    /* Device idle timeout uses 100-ns intervals and must not expire early. */
    if (!status && PoFxRegisterDevice(pdo, &description, &handle))
        status = (NTSTATUS)0xc0020818;
    if (handle) {
        uint32_t prior = not_required_calls;
        PoFxSetDeviceIdleTimeout(handle, 200000); /* 20 ms */
        PoFxStartDevicePowerManagement(handle);
        if (not_required_calls != prior)
            status = (NTSTATUS)0xc0020819;
        for (unsigned retry = 0; retry < 2000 && not_required_calls == prior; ++retry)
            delay();
        if (not_required_calls != prior + 1)
            status = (NTSTATUS)0xc002081a;
        PoFxUnregisterDevice(handle);
        handle = 0;
    }
    struct device_v1 v1 = {0};
    v1.version = 1;
    v1.count = 1;
    v1.components[0].count = 1;
    v1.components[0].states = states;
    if (!status && PoFxRegisterDevice(pdo, &v1, &handle))
        status = (NTSTATUS)0xc0020810;
    if (handle) {PoFxStartDevicePowerManagement(handle); PoFxUnregisterDevice(handle); handle = 0;}
    struct device_v3 v3 = {0};
    v3.version = 3;
    v3.count = 1;
    v3.components[0].state_count = 1;
    v3.components[0].states = states;
    if (!status && PoFxRegisterDevice(pdo, &v3, &handle))
        status = (NTSTATUS)0xc0020811;
    if (handle) {PoFxStartDevicePowerManagement(handle); PoFxUnregisterDevice(handle); handle = 0;}
    /* A dependent keeps its provider active until its own idle condition
     * completes. Exercise forward references as well as cycle rejection. */
    uint32_t provider = 1;
    description.count = 2;
    description.components[0].state_count = 1;
    description.components[0].wake_state = 0;
    description.components[0].provider_count = 1;
    description.components[0].providers = &provider;
    description.components[1].state_count = 1;
    description.components[1].states = states;
    description.components[1].provider_count = 1;
    description.components[1].providers = &self;
    if (!status && PoFxRegisterDevice(pdo, &description, &output) != (NTSTATUS)0xc000000d)
        status = (NTSTATUS)0xc0020813;
    description.components[1].provider_count = 0;
    if (!status && PoFxRegisterDevice(pdo, &description, &handle))
        status = (NTSTATUS)0xc0020814;
    if (handle) {
        uint32_t prior0 = idle_calls[0], prior1 = idle_calls[1];
        delayed_idle = 1;
        PoFxStartDevicePowerManagement(handle);
        if (idle_calls[0] != prior0 + 1 || idle_calls[1] != prior1 || pending_idle != 1)
            status = (NTSTATUS)0xc0020815;
        delayed_idle = 0;
        PoFxCompleteIdleCondition(handle, 0);
        pending_idle = 0;
        if (idle_calls[1] != prior1 + 1)
            status = (NTSTATUS)0xc0020816;
        uint32_t active0 = active_calls[0], active1 = active_calls[1];
        PoFxActivateComponent(handle, 0, 1);
        if (active_calls[0] != active0 + 1 || active_calls[1] != active1 + 1)
            status = (NTSTATUS)0xc0020817;
        PoFxUnregisterDevice(handle);
        handle = 0;
    }
    if (errors)
        status = (NTSTATUS)0xc0020812;
    IoDeleteDevice(pdo);
    return status;
}
