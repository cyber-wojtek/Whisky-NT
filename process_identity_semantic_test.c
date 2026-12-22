// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
__declspec(dllimport) void *memset(void *, int, size_t);
struct client_id { void *process; void *thread; };
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void *IoGetCurrentProcess(void);
__declspec(dllimport) void *PsGetCurrentProcess(void);
__declspec(dllimport) void *PsGetProcessId(void *process);
__declspec(dllimport) uint8_t PsIsSystemProcess(void *process);
__declspec(dllimport) void *PsGetCurrentProcessId(void);
__declspec(dllimport) void *PsGetCurrentThreadProcessId(void);
__declspec(dllimport) void *PsGetCurrentThreadId(void);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **, uint32_t, const void *, void *, struct client_id *, void (*)(void *), void *);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, void *);
__declspec(dllimport) void ObfDereferenceObject(void *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *IoAllocateWorkItem(void *);
__declspec(dllimport) void IoQueueWorkItem(void *, void (*)(void *, void *), uint32_t, void *);
__declspec(dllimport) void IoFreeWorkItem(void *);

struct observation {
    _Alignas(8) uint8_t ready[0x18], release[0x18];
    struct client_id before, after;
    void *native_thread;
    uint32_t errors;
};
static struct observation observations[3];
static void unload(void *driver) { (void)driver; }
static void (*volatile relocation_anchor)(void *) = unload;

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
        process != *(void **)(thread + 0xb8) ||
        process != *(void **)(thread + 0x220) ||
        PsGetProcessId(process) != id->process ||
        *(void **)(process + 0x440) != id->process ||
        process[0] != 3 || *(uint32_t *)(process + 0x5f0) == 0 ||
        PsIsSystemProcess(process) != (id->process == (void *)(uintptr_t)4))
        ++observation->errors;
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

NTSTATUS DriverEntry(void *driver, void *registry)
{
    void *handles[2] = {0}, *threads[2] = {0}, *device = 0, *work = 0;
    struct client_id created[2];
    struct observation parent = {0};
    struct client_id parent_id;
    NTSTATUS status = 0;
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020800;
    capture(&parent, &parent_id);
    if (parent.errors)
        return (NTSTATUS)0xc0020801;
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
        PsGetCurrentThreadId() != parent_id.thread)
        status = (NTSTATUS)0xc0020806;
    return status;
}
