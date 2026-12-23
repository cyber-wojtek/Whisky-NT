/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
typedef uint8_t BOOLEAN;
typedef uint64_t EX_RUNDOWN_REF;

struct rundown_cache {
    EX_RUNDOWN_REF *run_refs;
    void *pool_to_free;
    uint32_t run_ref_size;
    uint32_t number;
};

struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
};

struct dpc_request {
    uint64_t dpc[8];
    uint64_t event[3];
    struct rundown_cache *cache;
    uint32_t cpu;
    int32_t delta;
    NTSTATUS status;
};

#define NT_API __declspec(dllimport)
NT_API void ExInitializeRundownProtection(EX_RUNDOWN_REF *);
NT_API BOOLEAN ExAcquireRundownProtection(EX_RUNDOWN_REF *);
NT_API BOOLEAN ExAcquireRundownProtectionEx(EX_RUNDOWN_REF *, uint32_t);
NT_API void ExReleaseRundownProtection(EX_RUNDOWN_REF *);
NT_API void ExReleaseRundownProtectionEx(EX_RUNDOWN_REF *, uint32_t);
NT_API void ExWaitForRundownProtectionRelease(EX_RUNDOWN_REF *);
NT_API void ExRundownCompleted(EX_RUNDOWN_REF *);
NT_API void ExReInitializeRundownProtection(EX_RUNDOWN_REF *);
NT_API size_t ExSizeOfRundownProtectionCacheAware(void);
NT_API void ExInitializeRundownProtectionCacheAware(struct rundown_cache *,
                                                   size_t);
NT_API BOOLEAN ExAcquireRundownProtectionCacheAware(struct rundown_cache *);
NT_API BOOLEAN ExAcquireRundownProtectionCacheAwareEx(struct rundown_cache *,
                                                     uint32_t);
NT_API void ExReleaseRundownProtectionCacheAware(struct rundown_cache *);
NT_API void ExReleaseRundownProtectionCacheAwareEx(struct rundown_cache *,
                                                  uint32_t);
NT_API void ExWaitForRundownProtectionReleaseCacheAware(struct rundown_cache *);
NT_API void ExReInitializeRundownProtectionCacheAware(struct rundown_cache *);
NT_API struct rundown_cache *ExAllocateCacheAwareRundownProtection(uint32_t,
                                                                  uint32_t);
NT_API void ExFreeCacheAwareRundownProtection(struct rundown_cache *);
NT_API void *ExAllocatePoolWithTag(uint32_t, size_t, uint32_t);
NT_API void ExFreePool(void *);
NT_API uint32_t KeGetRecommendedSharedDataAlignment(void);
NT_API uint32_t KeQueryActiveProcessorCountEx(uint16_t);
NT_API uint32_t KeGetCurrentProcessorNumber(void);
NT_API void KeInitializeDpc(void *, void (*)(void *, void *, void *, void *),
                           void *);
NT_API void KeSetTargetProcessorDpc(void *, int8_t);
NT_API BOOLEAN KeInsertQueueDpc(void *, void *, void *);
NT_API void KeFlushQueuedDpcs(void);
NT_API void KeInitializeEvent(void *, uint32_t, BOOLEAN);
NT_API int32_t KeSetEvent(void *, int32_t, BOOLEAN);
NT_API NTSTATUS KeWaitForSingleObject(void *, uint32_t, uint8_t, BOOLEAN,
                                     const int64_t *);
NT_API NTSTATUS KeDelayExecutionThread(uint8_t, BOOLEAN, const int64_t *);
NT_API NTSTATUS PsCreateSystemThread(void **, uint32_t, void *, void *, void *,
                                    void (*)(void *), void *);
NT_API void PsTerminateSystemThread(NTSTATUS);
NT_API NTSTATUS ZwWaitForSingleObject(void *, BOOLEAN, const int64_t *);
NT_API NTSTATUS ZwClose(void *);

static const int64_t timeout = -50000000;
static const int64_t poll_interval = -10000;

static void unload(struct driver_object *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(struct driver_object *) = unload;

static void wait_plain(void *context)
{
    ExWaitForRundownProtectionRelease(context);
    PsTerminateSystemThread(0);
}

static void wait_cache(void *context)
{
    ExWaitForRundownProtectionReleaseCacheAware(context);
    PsTerminateSystemThread(0);
}

static NTSTATUS check_plain(void)
{
    struct {
        EX_RUNDOWN_REF rundown;
        uint64_t guard[8];
    } object;
    const int64_t poll = 0;
    void *worker;
    NTSTATUS status, joined;
    unsigned int attempt;

    for (unsigned int index = 0; index < 8; ++index)
        object.guard[index] = 0x0b395dec362cc89eULL;
    ExInitializeRundownProtection(&object.rundown);
    if (!ExAcquireRundownProtectionEx(&object.rundown, 2))
        return 0xc0012c01U;
    status = PsCreateSystemThread(&worker, 0x100000, 0, 0, 0, wait_plain,
                                  &object.rundown);
    if (status) {
        ExReleaseRundownProtectionEx(&object.rundown, 2);
        return status;
    }
    for (attempt = 0; attempt < 1000; ++attempt) {
        if (__atomic_load_n(&object.rundown, __ATOMIC_ACQUIRE) & 1)
            break;
        KeDelayExecutionThread(0, 0, &poll_interval);
    }
    ExReleaseRundownProtectionEx(&object.rundown, 1);
    if (attempt == 1000 || ZwWaitForSingleObject(worker, 0, &poll) != 0x102)
        status = 0xc0012c02U;
    ExReleaseRundownProtection(&object.rundown);
    joined = ZwWaitForSingleObject(worker, 0, 0);
    ZwClose(worker);
    if (status || joined || ExAcquireRundownProtection(&object.rundown))
        return status ? status : 0xc0012c03U;
    for (unsigned int index = 0; index < 8; ++index)
        if (object.guard[index] != 0x0b395dec362cc89eULL)
            return 0xc0012c04U;
    ExRundownCompleted(&object.rundown);
    ExReInitializeRundownProtection(&object.rundown);
    if (!ExAcquireRundownProtection(&object.rundown))
        return 0xc0012c05U;
    ExReleaseRundownProtection(&object.rundown);
    return 0;
}

static void rundown_dpc(void *dpc, void *context, void *argument1, void *argument2)
{
    struct dpc_request *request = context;

    (void)dpc;
    (void)argument1;
    (void)argument2;
    request->status = KeGetCurrentProcessorNumber() == request->cpu ?
                      0 : 0xc0012c06U;
    if (request->delta > 0) {
        if (!ExAcquireRundownProtectionCacheAwareEx(request->cache,
                                                    request->delta))
            request->status = 0xc0012c07U;
    } else {
        ExReleaseRundownProtectionCacheAwareEx(request->cache, -request->delta);
    }
    KeSetEvent(request->event, 0, 0);
}

static NTSTATUS run_dpc(struct rundown_cache *cache, uint32_t cpu, int32_t delta)
{
    struct dpc_request request;
    NTSTATUS status;

    request.cache = cache;
    request.cpu = cpu;
    request.delta = delta;
    KeInitializeEvent(request.event, 0, 0);
    KeInitializeDpc(request.dpc, rundown_dpc, &request);
    KeSetTargetProcessorDpc(request.dpc, (int8_t)cpu);
    if (!KeInsertQueueDpc(request.dpc, 0, 0))
        return 0xc0012c08U;
    status = KeWaitForSingleObject(request.event, 0, 0, 0, &timeout);
    KeFlushQueuedDpcs();
    return status ? status : request.status;
}

static int cache_closed(struct rundown_cache *cache)
{
    for (uint32_t index = 0; index < cache->number; ++index) {
        uint8_t *slot = (uint8_t *)cache->run_refs + index * cache->run_ref_size;

        if (!(__atomic_load_n((EX_RUNDOWN_REF *)slot, __ATOMIC_ACQUIRE) & 1))
            return 0;
    }
    return 1;
}

static NTSTATUS check_cache(struct rundown_cache *cache)
{
    const int64_t poll = 0;
    uint32_t cpus = KeQueryActiveProcessorCountEx(0);
    void *worker;
    NTSTATUS status, joined;
    unsigned int attempt;

    if (cpus > 1) {
        status = run_dpc(cache, 1, 2);
        if (status)
            return status;
        status = run_dpc(cache, 0, -1);
        if (status)
            return status;
    } else if (!ExAcquireRundownProtectionCacheAware(cache)) {
        return 0xc0012c09U;
    }
    status = PsCreateSystemThread(&worker, 0x100000, 0, 0, 0, wait_cache, cache);
    if (status) {
        ExReleaseRundownProtectionCacheAware(cache);
        return status;
    }
    for (attempt = 0; attempt < 1000; ++attempt) {
        if (cache_closed(cache))
            break;
        KeDelayExecutionThread(0, 0, &poll_interval);
    }
    if (attempt == 1000 || ZwWaitForSingleObject(worker, 0, &poll) != 0x102)
        status = 0xc0012c0aU;
    ExReleaseRundownProtectionCacheAware(cache);
    joined = ZwWaitForSingleObject(worker, 0, 0);
    ZwClose(worker);
    if (status || joined || ExAcquireRundownProtectionCacheAware(cache))
        return status ? status : 0xc0012c0bU;
    ExReInitializeRundownProtectionCacheAware(cache);
    if (!ExAcquireRundownProtectionCacheAware(cache))
        return 0xc0012c0cU;
    ExReleaseRundownProtectionCacheAware(cache);
    return 0;
}

NTSTATUS DriverEntry(struct driver_object *driver, void *registry)
{
    const uint32_t tag = 0x644e7552U;
    const size_t size = ExSizeOfRundownProtectionCacheAware();
    struct rundown_cache *cache;
    NTSTATUS status;

    (void)registry;
    status = check_plain();
    if (status)
        return status;
    cache = ExAllocatePoolWithTag(0x200, size, tag);
    if (!cache)
        return 0xc000009aU;
    ExInitializeRundownProtectionCacheAware(cache, size);
    if (cache->number < 1 ||
        (cache->number > 1 &&
         cache->run_ref_size != KeGetRecommendedSharedDataAlignment()))
        status = 0xc0012c0dU;
    else
        status = check_cache(cache);
    ExFreePool(cache);
    if (status)
        return status;
    cache = ExAllocateCacheAwareRundownProtection(0x200, tag);
    if (!cache)
        return 0xc000009aU;
    status = check_cache(cache);
    ExFreeCacheAwareRundownProtection(cache);
    if (status)
        return status;
    driver->unload = unload_pointer;
    return 0;
}
