// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t status_t;
typedef uintptr_t handle_t;
struct oa {
    uint32_t length, pad;
    handle_t root;
    void *name;
    uint32_t flags, reserved;
    void *sd, *qos;
};
struct view {
    uint32_t flags, pad;
    handle_t section;
    void *base;
    uintptr_t size;
};
extern status_t ZwAlpcCreatePort(handle_t *, const struct oa *, const void *);
extern status_t ZwAlpcCreatePortSection(handle_t, uint32_t, handle_t, uintptr_t,
                                        handle_t *, uintptr_t *);
extern status_t ZwAlpcCreateSectionView(handle_t, uint32_t, struct view *);
extern status_t ZwAlpcDeleteSectionView(handle_t, uint32_t, void *);
extern status_t ZwClose(handle_t);
extern uintptr_t PsGetCurrentProcessId(void);
extern status_t PsSetCreateProcessNotifyRoutine(void (*)(uintptr_t, uintptr_t, uint8_t), uint8_t);
extern status_t KeDelayExecutionThread(uint8_t, uint8_t, const int64_t *);
extern status_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

static const struct oa kernel = {48, 0, 0, 0, 0x200, 0, 0, 0};
static const uint64_t settings[9] = {0, 0, 512, 0, 0, 0, 65536};
static unsigned phase, finished;
static uintptr_t owner, exited;
static handle_t port;
static struct view region;
static status_t result;
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static status_t create_view(void)
{
    uintptr_t actual = 0;

    region.base = 0;
    region.size = 8 * 4096;
    if (ZwAlpcCreatePort(&port, &kernel, settings) ||
        ZwAlpcCreatePortSection(port, 0, 0, 65536, &region.section, &actual) ||
        actual != 65536 || ZwAlpcCreateSectionView(port, 0, &region))
        return 0xc1030001;
    DbgPrintEx(0, 0, "W103 mapped phase=%u base=%llx\n",
               __atomic_load_n(&phase, __ATOMIC_ACQUIRE), (uintptr_t)region.base);
    return 0;
}

static void notify(uintptr_t parent, uintptr_t id, uint8_t create)
{
    unsigned n = __atomic_load_n(&phase, __ATOMIC_ACQUIRE);
    (void)parent;
    if (!create) {
        if (__atomic_load_n(&owner, __ATOMIC_ACQUIRE) == id)
            __atomic_store_n(&exited, id, __ATOMIC_RELEASE);
        return;
    }
    if (!n || id != PsGetCurrentProcessId())
        return;
    if (n == 1 || n == 4 || n == 6) {
        __atomic_store_n(&owner, id, __ATOMIC_RELEASE);
        result = create_view();
    } else if (__atomic_load_n(&owner, __ATOMIC_ACQUIRE) == id) {
        result = 0xc1030002;
    } else if (n == 2) {
        status_t first = ZwAlpcDeleteSectionView(port, 0, region.base);
        status_t duplicate = ZwAlpcDeleteSectionView(port, 0, region.base);
        DbgPrintEx(0, 0, "W103 remote first=%08x duplicate=%08x\n", first, duplicate);
        if (first || duplicate != 0xc0000141)
            result = 0xc1030003;
        if (!result) {
            /* Preserve the existing creator-process guard. Same-process
             * region reuse is covered by alpc_section_semantic_test. */
            struct view denied = region;
            denied.base = 0;
            status_t status = ZwAlpcCreateSectionView(port, 0, &denied);
            DbgPrintEx(0, 0, "W103 foreign create=%08x base=%llx\n",
                       status, (uintptr_t)denied.base);
            if (status != 0xc0000022 || denied.base || denied.size != region.size)
                result = 0xc1030004;
        }
    } else {
        result = ZwClose(port);
        if (!result)
            port = 0;
    }
    __atomic_store_n(&finished, n, __ATOMIC_RELEASE);
}

status_t DriverEntry(void *driver, void *registry)
{
    const int64_t tick = -100000;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = anchor;
    result = PsSetCreateProcessNotifyRoutine(notify, 0);
    if (result)
        return result;
    /* Phase 3 requires a separate registration after the controller
     * observes deletion in the live owner. Only then may the port close. */
    for (unsigned n = 1; n <= 7 && !result; n++) {
        __atomic_store_n(&phase, n, __ATOMIC_RELEASE);
        DbgPrintEx(0, 0, "W103 ready phase=%u\n", n);
        for (unsigned i = 0; i < 1000 &&
             __atomic_load_n(&finished, __ATOMIC_ACQUIRE) != n; i++)
            KeDelayExecutionThread(0, 0, &tick);
        __atomic_store_n(&phase, 0, __ATOMIC_RELEASE);
        if (__atomic_load_n(&finished, __ATOMIC_ACQUIRE) != n)
            result = 0xc1030010 + n;
        if (n == 6 && !result) {
            for (unsigned i = 0; i < 1000 &&
                 __atomic_load_n(&exited, __ATOMIC_ACQUIRE) !=
                 __atomic_load_n(&owner, __ATOMIC_ACQUIRE); i++)
                KeDelayExecutionThread(0, 0, &tick);
            if (__atomic_load_n(&exited, __ATOMIC_ACQUIRE) !=
                __atomic_load_n(&owner, __ATOMIC_ACQUIRE))
                result = 0xc1030020;
        }
    }
    if (PsSetCreateProcessNotifyRoutine(notify, 1) && !result)
        result = 0xc1030021;
    if (port)
        ZwClose(port);
    DbgPrintEx(0, 0, "W103 complete status=%08x\n", result);
    return result;
}
