/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>

struct lock_handle {
    struct lock_handle *next;
    uintptr_t lock;
    uint8_t old_irql;
};

struct waiter {
    uint64_t dpc[8];
    struct lock_handle handle;
    uint32_t cpu;
    uint32_t order;
    uint8_t irql;
    uint8_t effective_irql;
    uint8_t released_irql;
};

struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
};

_Static_assert(sizeof(struct lock_handle) == 24, "AMD64 KLOCK_QUEUE_HANDLE");

#define NT_API __declspec(dllimport)
NT_API void KeAcquireInStackQueuedSpinLock(uint64_t *, struct lock_handle *);
NT_API void KeAcquireInStackQueuedSpinLockAtDpcLevel(uint64_t *, struct lock_handle *);
NT_API void KeAcquireInStackQueuedSpinLockRaiseToSynch(uint64_t *, struct lock_handle *);
NT_API void KeReleaseInStackQueuedSpinLock(struct lock_handle *);
NT_API void KeReleaseInStackQueuedSpinLockFromDpcLevel(struct lock_handle *);
NT_API uint8_t KeGetCurrentIrql(void);
NT_API uint8_t KeGetEffectiveIrql(void);
NT_API uint32_t KeGetCurrentProcessorNumber(void);
NT_API void KeInitializeDpc(void *, void (*)(void *, void *, void *, void *), void *);
NT_API void KeSetTargetProcessorDpc(void *, int8_t);
NT_API uint8_t KeInsertQueueDpc(void *, void *, void *);
NT_API void KeFlushQueuedDpcs(void);
NT_API uint64_t KeQueryInterruptTimePrecise(uint64_t *);

static uint64_t lock;
static uint32_t acquisition_order;
static struct waiter waiters[2];

static void wait_for_lock(void *dpc, void *context, void *first, void *second)
{
    struct waiter *waiter = context;

    (void)dpc;
    (void)first;
    (void)second;
    waiter->handle.old_irql = 0xfe;
    KeAcquireInStackQueuedSpinLockAtDpcLevel(&lock, &waiter->handle);
    waiter->cpu = KeGetCurrentProcessorNumber();
    waiter->irql = KeGetCurrentIrql();
    waiter->effective_irql = KeGetEffectiveIrql();
    waiter->order = ++acquisition_order;
    KeReleaseInStackQueuedSpinLockFromDpcLevel(&waiter->handle);
    waiter->released_irql = KeGetCurrentIrql();
}

static int wait_for_successor(struct lock_handle *owner, struct lock_handle *next)
{
    uint64_t counter;
    uint64_t started = KeQueryInterruptTimePrecise(&counter);

    do {
        if (__atomic_load_n(&owner->next, __ATOMIC_ACQUIRE) == next)
            return 1;
        __asm__ volatile("pause");
    } while (KeQueryInterruptTimePrecise(&counter) - started < 20000000);
    return 0;
}

static void unload(struct driver_object *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(struct driver_object *) = unload;

int32_t DriverEntry(struct driver_object *driver, void *registry)
{
    struct lock_handle owner;
    uint8_t initial = KeGetCurrentIrql();
    int32_t status = 0;

    (void)registry;
    if (initial || KeGetCurrentProcessorNumber() != 0)
        return 0xc0012d01U;
    if (KeGetEffectiveIrql() != initial)
        return 0xc0012d06U;
    for (unsigned int index = 0; index < 2; ++index) {
        KeInitializeDpc(waiters[index].dpc, wait_for_lock, &waiters[index]);
        KeSetTargetProcessorDpc(waiters[index].dpc, index + 1);
    }

    KeAcquireInStackQueuedSpinLock(&lock, &owner);
    if (KeGetCurrentIrql() != 2 || KeGetEffectiveIrql() != 2 ||
        owner.old_irql != initial ||
        owner.lock != (uintptr_t)&lock || owner.next || lock != (uintptr_t)&owner)
        status = 0xc0012d02U;
    for (unsigned int index = 0; !status && index < 2; ++index) {
        struct lock_handle *previous = index ? &waiters[index - 1].handle : &owner;

        if (!KeInsertQueueDpc(waiters[index].dpc, NULL, NULL) ||
            !wait_for_successor(previous, &waiters[index].handle) ||
            __atomic_load_n(&waiters[index].handle.lock, __ATOMIC_ACQUIRE) !=
                ((uintptr_t)&lock | 1))
            status = 0xc0012d03U;
    }
    KeReleaseInStackQueuedSpinLock(&owner);
    KeFlushQueuedDpcs();
    if (status)
        return status;
    if (lock || owner.next || KeGetCurrentIrql() != initial)
        return 0xc0012d04U;
    for (unsigned int index = 0; index < 2; ++index) {
        struct waiter *waiter = &waiters[index];

        if (waiter->order != index + 1 || waiter->cpu != index + 1 ||
            waiter->irql != 2 || waiter->effective_irql != 2 ||
            waiter->released_irql != 2 ||
            waiter->handle.old_irql != 0xfe || waiter->handle.next)
            return 0xc0012d05U;
    }
    KeAcquireInStackQueuedSpinLockRaiseToSynch(&lock, &owner);
    if (KeGetCurrentIrql() != 12 || owner.old_irql != initial)
        status = 0xc0012d06U;
    KeReleaseInStackQueuedSpinLock(&owner);
    if (lock || KeGetCurrentIrql() != initial)
        status = 0xc0012d07U;
    if (!status)
        driver->unload = unload_pointer;
    return status;
}
