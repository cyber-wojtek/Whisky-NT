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
static uintptr_t owner;
static handle_t port;
static struct view region;
static status_t result;
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static void notify(uintptr_t parent, uintptr_t id, uint8_t create)
{
    unsigned n = __atomic_load_n(&phase, __ATOMIC_ACQUIRE);
    (void)parent;
    if (!create || !n || id != PsGetCurrentProcessId())
        return;
    if (n == 1) {
        owner = id;
        result = ZwAlpcCreatePort(&port, &kernel, settings);
    } else if (id == owner) {
        result = 0xc1300001;
    } else if (n == 2) {
        uintptr_t actual = 0;
        result = ZwAlpcCreatePortSection(port, 0, 0, 65536, &region.section, &actual);
        if (!result && actual != 65536)
            result = 0xc1300002;
        if (!result) {
            region.size = 32768;
            result = ZwAlpcCreateSectionView(port, 0, &region);
        }
        DbgPrintEx(0, 0, "W130 owner=%llx creator=%llx view=%llx status=%08x\n",
                   owner, id, (uintptr_t)region.base, result);
    } else if (n == 3) {
        struct view foreign = {0};
        foreign.section = region.section;
        foreign.size = 4096;
        status_t denied = ZwAlpcCreateSectionView(port, 0, &foreign);
        status_t first = ZwAlpcDeleteSectionView(port, 0, region.base);
        status_t duplicate = ZwAlpcDeleteSectionView(port, 0, region.base);
        DbgPrintEx(0, 0, "W130 foreign=%08x delete=%08x duplicate=%08x\n",
                   denied, first, duplicate);
        if (denied != 0xc0000022 || foreign.base || foreign.size != 4096 ||
            first || duplicate != 0xc0000141)
            result = 0xc1300003;
    } else {
        /* The controller starts phase 4 only after waitpid observed the
         * port owner's exit. DriverEntry retains a different live mm. */
        result = 0;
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
    for (unsigned n = 1; n <= 4 && !result; n++) {
        __atomic_store_n(&phase, n, __ATOMIC_RELEASE);
        DbgPrintEx(0, 0, "W130 ready phase=%u\n", n);
        for (unsigned i = 0; i < 1000 &&
             __atomic_load_n(&finished, __ATOMIC_ACQUIRE) != n; i++)
            KeDelayExecutionThread(0, 0, &tick);
        __atomic_store_n(&phase, 0, __ATOMIC_RELEASE);
        if (__atomic_load_n(&finished, __ATOMIC_ACQUIRE) != n)
            result = 0xc1300010 + n;
    }
    if (!result) {
        struct view dead = {0};
        uintptr_t actual = 0;
        result = ZwAlpcCreatePortSection(port, 0, 0, 65536, &dead.section, &actual);
        for (unsigned i = 0; i < 2 && !result; i++) {
            dead.size = 4096;
            status_t status = ZwAlpcCreateSectionView(port, 0, &dead);
            DbgPrintEx(0, 0, "W130 dead owner attempt=%u status=%08x base=%llx size=%llx\n",
                       i, status, (uintptr_t)dead.base, dead.size);
            if (status != 0xc000010a || dead.base || dead.size != 4096)
                result = 0xc1300021;
        }
    }
    if (PsSetCreateProcessNotifyRoutine(notify, 1) && !result)
        result = 0xc1300020;
    if (port)
        ZwClose(port);
    DbgPrintEx(0, 0, "W130 complete status=%08x\n", result);
    return result;
}
