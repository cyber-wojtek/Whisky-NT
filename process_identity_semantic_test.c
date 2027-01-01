// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
__declspec(dllimport) void *memset(void *, int, size_t);
struct client_id { void *process; void *thread; };
struct unicode_string {
    uint16_t length, maximum_length;
    uint16_t *buffer;
};
struct subject_context {
    void *client_token;
    int32_t impersonation_level;
    uint32_t padding;
    void *primary_token;
    void *process_audit_id;
};
struct silo_monitor_registration {
    uint8_t version, notify_host, new_silos_only;
    const struct unicode_string *name;
    NTSTATUS (*create)(void *);
    void (*terminate)(void *);
};
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void *IoGetCurrentProcess(void);
__declspec(dllimport) void *PsGetCurrentProcess(void);
__declspec(dllimport) void *PsGetCurrentThreadProcess(void);
__declspec(dllimport) void *PsGetProcessId(void *process);
__declspec(dllimport) int64_t PsGetProcessCreateTimeQuadPart(const void *);
__declspec(dllimport) NTSTATUS PsLookupProcessByProcessId(void *, void **);
__declspec(dllimport) NTSTATUS PsSetCreateProcessNotifyRoutine(
    void (*)(void *, void *, uint8_t), uint8_t);
__declspec(dllimport) uint8_t PsIsSystemProcess(void *process);
__declspec(dllimport) void *PsGetCurrentProcessId(void);
__declspec(dllimport) void *PsGetCurrentThreadProcessId(void);
__declspec(dllimport) void *PsGetCurrentThreadId(void);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **, uint32_t, const void *, void *, struct client_id *, void (*)(void *), void *);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, void *);
__declspec(dllimport) void ObfDereferenceObject(void *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) NTSTATUS ZwQueryInformationProcess(
    void *handle, uint32_t information_class, void *information,
    uint32_t length, uint32_t *return_length);
__declspec(dllimport) void SeCaptureSubjectContext(struct subject_context *);
__declspec(dllimport) void SeReleaseSubjectContext(struct subject_context *);
__declspec(dllimport) NTSTATUS SeQueryAuthenticationIdToken(const void *, uint64_t *);
__declspec(dllimport) NTSTATUS SeLocateProcessImageName(const void *, struct unicode_string **);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) uint64_t KeQueryInterruptTimePrecise(uint64_t *);
__declspec(dllimport) void KeQuerySystemTimePrecise(int64_t *);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *IoAllocateWorkItem(void *);
__declspec(dllimport) void IoQueueWorkItem(void *, void (*)(void *, void *), uint32_t, void *);
__declspec(dllimport) void IoFreeWorkItem(void *);
__declspec(dllimport) int DbgPrintEx(unsigned int, unsigned int, const char *, ...);
__declspec(dllimport) NTSTATUS PsRegisterSiloMonitor(
    const struct silo_monitor_registration *, void **);
__declspec(dllimport) NTSTATUS PsStartSiloMonitor(void *);
__declspec(dllimport) void PsUnregisterSiloMonitor(void *);

struct observation {
    _Alignas(8) uint8_t ready[0x18], release[0x18];
    struct client_id before, after;
    void *native_thread;
    int64_t creation_time;
    uint32_t cookie;
    uint32_t errors;
};
static struct observation observations[3];
static void unload(void *driver) { (void)driver; }
static void (*volatile relocation_anchor)(void *) = unload;
static _Alignas(8) uint8_t child_exited[0x18];
static void *child_process, *child_id;
static int64_t child_creation_time, ordinary_creation_time;
static uint32_t child_cookie, child_errors;
static void *monitor_thread, *monitor_process, *monitor_process_id;
static uint32_t monitor_callbacks, monitor_errors;

static void observe_system_attachment(void *silo)
{
    const uint8_t *thread = KeGetCurrentThread();
    void *process = PsGetCurrentProcess();

    ++monitor_callbacks;
    if (silo || thread != monitor_thread || !process || process == monitor_process ||
        process != IoGetCurrentProcess() || !PsIsSystemProcess(process) ||
        *(void *const *)(thread + 0xb8) != process ||
        *(void *const *)(thread + 0x220) != monitor_process ||
        PsGetCurrentThreadProcess() != monitor_process ||
        PsGetCurrentProcessId() != monitor_process_id ||
        PsGetCurrentThreadProcessId() != monitor_process_id)
        ++monitor_errors;
}

static NTSTATUS monitor_create(void *silo)
{
    observe_system_attachment(silo);
    return 0;
}

static NTSTATUS test_system_attachment(void)
{
    static uint16_t name_text[] = u"WhiskyProcessIdentity";
    static const struct unicode_string name = {
        sizeof(name_text) - sizeof(name_text[0]), sizeof(name_text), name_text
    };
    const struct silo_monitor_registration registration = {
        1, 1, 1, &name, monitor_create, observe_system_attachment
    };
    void *monitor = NULL;
    NTSTATUS status;

    monitor_thread = KeGetCurrentThread();
    monitor_process = PsGetCurrentProcess();
    monitor_process_id = PsGetCurrentProcessId();
    monitor_callbacks = monitor_errors = 0;
    status = PsRegisterSiloMonitor(&registration, &monitor);
    if (status)
        return status;
    status = PsStartSiloMonitor(monitor);
    PsUnregisterSiloMonitor(monitor);
    if (status)
        return status;
    if (monitor_callbacks != 2 || monitor_errors ||
        PsGetCurrentProcess() != monitor_process ||
        PsGetCurrentThreadProcess() != monitor_process ||
        KeGetCurrentThread() != monitor_thread ||
        PsGetCurrentProcessId() != monitor_process_id)
        return (NTSTATUS)0xc0020810;
    return 0;
}

static NTSTATUS query_current_cookie(uint32_t *cookie, uint32_t *length)
{
    return ZwQueryInformationProcess((void *)(uintptr_t)-1, 0x24, cookie,
                                     sizeof(*cookie), length);
}

static int current_token_authentication_id_valid(void)
{
    struct subject_context subject = {0};
    uint64_t id = 0;
    uint64_t stored_id = 0;
    const uint8_t *token;
    NTSTATUS status, rejected;
    int valid;

    SeCaptureSubjectContext(&subject);
    token = subject.client_token ? subject.client_token : subject.primary_token;
    if (token)
        stored_id = *(const uint64_t *)(token + 0x18);
    status = SeQueryAuthenticationIdToken(token, &id);
    rejected = SeQueryAuthenticationIdToken(token, NULL);
    valid = token && !status && id == 0x3e7 && id == stored_id &&
            rejected == (NTSTATUS)0xc0000005;
    if (!valid)
        DbgPrintEx(0, 0, "whisky token authentication fixture status=%08x id=%llx stored=%llx rejected=%08x\n",
                   (uint32_t)status, (unsigned long long)id,
                   (unsigned long long)stored_id, (uint32_t)rejected);
    SeReleaseSubjectContext(&subject);
    return valid;
}

static int process_audit_image_name_valid(const uint8_t *process, int system)
{
    struct unicode_string *first = (void *)(uintptr_t)1;
    struct unicode_string *second = NULL;
    const struct unicode_string *stored = *(const void *const *)(process + 0x5c0);
    NTSTATUS status = SeLocateProcessImageName(process, &first);
    int valid;

    if (status || !first || !stored)
        return 0;
    valid = !SeLocateProcessImageName(process, &second) && second &&
            first != second && first != stored && second != stored &&
            SeLocateProcessImageName(process, (void *)(uintptr_t)1) ==
                (NTSTATUS)0xc0000005;
    if (system) {
        valid = valid && !stored->length && !stored->maximum_length &&
                !stored->buffer && !first->length && !first->maximum_length &&
                !first->buffer && !second->length && !second->maximum_length &&
                !second->buffer;
    } else if (valid) {
        const uint16_t *source = (const uint16_t *)stored->buffer;
        uint16_t *one = (uint16_t *)first->buffer;
        const uint16_t *two = (const uint16_t *)second->buffer;

        valid = stored->length && !(stored->length & 1) &&
                stored->maximum_length == stored->length + 2 &&
                first->length == stored->length && second->length == stored->length &&
                first->maximum_length == stored->maximum_length &&
                second->maximum_length == stored->maximum_length &&
                source && source[0] == '/' && !source[stored->length / 2] &&
                one == (uint16_t *)(first + 1) && two == (const uint16_t *)(second + 1);
        for (unsigned int i = 0; valid && i < stored->maximum_length / 2; ++i)
            valid = one[i] == source[i] && two[i] == source[i];
        if (valid) {
            one[0] = 0;
            valid = source[0] == '/' && two[0] == '/';
        }
    }
    if (first != stored)
        ExFreePoolWithTag(first, 0x6e497350);
    if (second && second != first && second != stored)
        ExFreePoolWithTag(second, 0x6e497350);
    return valid;
}

static void capture(struct observation *observation, struct client_id *id)
{
    uint8_t *thread = KeGetCurrentThread();
    uint8_t *process = IoGetCurrentProcess();
    id->process = PsGetCurrentProcessId();
    id->thread = PsGetCurrentThreadId();
    if (!id->process || !id->thread || id->process == id->thread ||
        ((uintptr_t)id->process & 3) || ((uintptr_t)id->thread & 3) ||
        PsGetCurrentThreadProcessId() != id->process ||
        *(void **)(thread + 0x478) != id->process ||
        *(void **)(thread + 0x480) != id->thread)
        ++observation->errors;
    if (!process || process != PsGetCurrentProcess() ||
        process != PsGetCurrentThreadProcess() ||
        process != *(void **)(thread + 0xb8) ||
        process != *(void **)(thread + 0x220) ||
        PsGetProcessId(process) != id->process ||
        *(void **)(process + 0x440) != id->process ||
        process[0] != 3 || *(uint32_t *)(process + 0x5f0) == 0 ||
        PsIsSystemProcess(process) != (id->process == (void *)(uintptr_t)4))
        ++observation->errors;
    if (process) {
        int64_t now;
        int64_t creation = PsGetProcessCreateTimeQuadPart(process);
        uint32_t cookie = 0, length = 0;

        KeQuerySystemTimePrecise(&now);
        if (creation <= 116444736000000000LL || creation > now ||
            creation != *(const int64_t *)(process + 0x468) ||
            (observation->creation_time && observation->creation_time != creation))
            ++observation->errors;
        observation->creation_time = creation;
        if (query_current_cookie(&cookie, &length) || length != sizeof(cookie) ||
            !cookie || cookie != *(const uint32_t *)(process + 0x528) ||
            (observation->cookie && cookie != observation->cookie))
            ++observation->errors;
        observation->cookie = cookie;
        if (!current_token_authentication_id_valid())
            ++observation->errors;
        if (!process_audit_image_name_valid(process, PsIsSystemProcess(process)))
            ++observation->errors;
    }
}

static void system_thread(void *context)
{
    struct observation *observation = context;
    observation->native_thread = KeGetCurrentThread();
    capture(observation, &observation->before);
    KeSetEvent(observation->ready, 0, 0);
    if (KeWaitForSingleObject(observation->release, 0, 0, 0, 0))
        ++observation->errors;
    capture(observation, &observation->after);
    PsTerminateSystemThread(0);
}

static void work_item(void *device, void *context)
{
    struct observation *observation = context;
    (void)device;
    capture(observation, &observation->before);
    KeSetEvent(observation->ready, 0, 0);
}

static void child_notification(void *parent_id, void *id, uint8_t creating)
{
    (void)parent_id;
    if (creating && !child_process) {
        if (PsLookupProcessByProcessId(id, &child_process)) {
            ++child_errors;
            return;
        }
        child_id = id;
        child_creation_time = PsGetProcessCreateTimeQuadPart(child_process);
        if (child_creation_time <= ordinary_creation_time ||
            PsIsSystemProcess(child_process) ||
            child_process != PsGetCurrentProcess() ||
            query_current_cookie(&child_cookie, NULL) || !child_cookie)
            ++child_errors;
    } else if (!creating && id == child_id) {
        if (PsGetProcessCreateTimeQuadPart(child_process) != child_creation_time ||
            *(const uint32_t *)((const uint8_t *)child_process + 0x528) != child_cookie)
            ++child_errors;
        KeSetEvent(child_exited, 0, 0);
    }
}

static NTSTATUS test_retired_process(int64_t creation_time)
{
    const int64_t limit = -100000000;
    const int64_t interval = -10000;
    void *found;
    uint64_t counter, deadline;
    NTSTATUS status;

    ordinary_creation_time = creation_time;
    child_process = child_id = 0;
    child_errors = 0;
    KeInitializeEvent(child_exited, 0, 0);
    status = PsSetCreateProcessNotifyRoutine(child_notification, 0);
    if (status)
        return status;
    DbgPrintEx(0, 0, "whisky process creation time fixture ready\n");
    status = KeWaitForSingleObject(child_exited, 0, 0, 0, &limit);
    if (PsSetCreateProcessNotifyRoutine(child_notification, 1) || status ||
        child_errors || !child_process)
        status = (NTSTATUS)0xc0020807;
    if (!status && PsGetProcessCreateTimeQuadPart(child_process) != child_creation_time)
        status = (NTSTATUS)0xc002080a;
    if (child_process)
        ObfDereferenceObject(child_process);
    if (!status) {
        deadline = KeQueryInterruptTimePrecise(&counter) + 10000000;
        do {
            found = 0;
            status = PsLookupProcessByProcessId(child_id, &found);
            if (status)
                break;
            ObfDereferenceObject(found);
            status = KeDelayExecutionThread(0, 0, &interval);
            if (status)
                break;
        } while (KeQueryInterruptTimePrecise(&counter) < deadline);
        if (status != (NTSTATUS)0xc000000b || found) {
            DbgPrintEx(0, 0, "whisky process creation time fixture lookup status=%08x object=%p\n",
                       (uint32_t)status, found);
            status = (NTSTATUS)0xc0020808;
        } else {
            status = 0;
        }
    }
    return status;
}

static NTSTATUS test_cookie_failures(void *thread_handle, uint32_t expected_cookie)
{
    void *current = (void *)(uintptr_t)-1;
    uint32_t output = 0x11223344, length = 0x55667788;

    if (ZwQueryInformationProcess(current, 0x24, &output, 3, &length) !=
            (NTSTATUS)0xc0000004 ||
        ZwQueryInformationProcess(current, 0x24, &output, 8, &length) !=
            (NTSTATUS)0xc0000004 ||
        ZwQueryInformationProcess(current, 0xffff, &output, 4, &length) !=
            (NTSTATUS)0xc0000003 ||
        ZwQueryInformationProcess(NULL, 0x24, &output, 4, &length) !=
            (NTSTATUS)0xc0000008 ||
        ZwQueryInformationProcess(thread_handle, 0x24, &output, 4, &length) !=
            (NTSTATUS)0xc0000024 ||
        output != 0x11223344 || length != 0x55667788)
        return (NTSTATUS)0xc002080b;
    if (query_current_cookie(&output, NULL) || output != expected_cookie)
        return (NTSTATUS)0xc002080c;
    return 0;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    void *handles[2] = {0}, *threads[2] = {0}, *device = 0, *work = 0;
    struct client_id created[2];
    struct observation parent = {0};
    struct client_id parent_id;
    NTSTATUS status = 0;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020800;
    capture(&parent, &parent_id);
    if (parent.errors)
        return (NTSTATUS)0xc0020801;
    if (!((const struct unicode_string *)registry)->length)
        return parent_id.process == (void *)(uintptr_t)4 ? 0 : (NTSTATUS)0xc002080e;
    status = test_system_attachment();
    if (status)
        return status;
    for (unsigned index = 0; index < 3; ++index) {
        memset(&observations[index], 0, sizeof(observations[index]));
        KeInitializeEvent(observations[index].ready, 0, 0);
        KeInitializeEvent(observations[index].release, 0, 0);
    }
    for (unsigned index = 0; index < 2; ++index) {
        status = PsCreateSystemThread(&handles[index], 0x1fffff, 0, 0,
                                      &created[index], system_thread,
                                      &observations[index]);
        if (status < 0)
            goto cleanup;
        status = ObReferenceObjectByHandle(handles[index], 0x100000, 0, 0,
                                            &threads[index], 0);
        if (status < 0)
            goto cleanup;
        status = KeWaitForSingleObject(observations[index].ready, 0, 0, 0, 0);
        if (status)
            goto cleanup;
        if (observations[index].errors ||
            created[index].process != (void *)(uintptr_t)4 ||
            created[index].process != observations[index].before.process ||
            created[index].thread != observations[index].before.thread ||
            threads[index] != observations[index].native_thread ||
            created[index].thread == parent_id.thread ||
            created[index].thread == parent_id.process) {
            status = (NTSTATUS)0xc0020802;
            goto cleanup;
        }
    }
    if (created[0].thread == created[1].thread) {
        status = (NTSTATUS)0xc0020803;
        goto cleanup;
    }
    status = test_cookie_failures(handles[0], parent.cookie);
    if (status)
        goto cleanup;
    status = IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &device);
    if (status < 0)
        goto cleanup;
    work = IoAllocateWorkItem(device);
    if (!work) {
        status = (NTSTATUS)0xc000009a;
        goto cleanup;
    }
    IoQueueWorkItem(work, work_item, 1, &observations[2]);
    status = KeWaitForSingleObject(observations[2].ready, 0, 0, 0, 0);
    if (!status && (observations[2].errors ||
        observations[2].before.process != created[0].process ||
        observations[2].before.thread == created[0].thread ||
        observations[2].before.thread == created[1].thread))
        status = (NTSTATUS)0xc0020804;
    if (!status && (observations[0].creation_time != observations[1].creation_time ||
                   observations[0].creation_time != observations[2].creation_time ||
                   observations[0].creation_time >= parent.creation_time))
        status = (NTSTATUS)0xc0020809;
    if (!status && (observations[0].cookie != observations[1].cookie ||
                   observations[0].cookie != observations[2].cookie))
        status = (NTSTATUS)0xc002080d;
cleanup:
    for (unsigned index = 0; index < 2; ++index)
        KeSetEvent(observations[index].release, 0, 0);
    for (unsigned index = 0; index < 2; ++index) {
        if (handles[index] && !threads[index])
            ObReferenceObjectByHandle(handles[index], 0, 0, 0, &threads[index], 0);
        if (threads[index]) {
            NTSTATUS waited = KeWaitForSingleObject(threads[index], 0, 0, 0, 0);
            if (!status && (waited || observations[index].errors ||
                observations[index].after.process != created[index].process ||
                observations[index].after.thread != created[index].thread))
                status = (NTSTATUS)0xc0020805;
            ObfDereferenceObject(threads[index]);
        }
        if (handles[index])
            ZwClose(handles[index]);
    }
    if (work)
        IoFreeWorkItem(work);
    if (device)
        IoDeleteDevice(device);
    if (PsGetCurrentProcessId() != parent_id.process ||
        PsGetCurrentThreadId() != parent_id.thread ||
        PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess()) != parent.creation_time)
        status = (NTSTATUS)0xc0020806;
    if (!status)
        status = test_retired_process(parent.creation_time);
    return status;
}
