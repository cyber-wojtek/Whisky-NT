/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
__declspec(dllimport) NTSTATUS DbgSetDebugFilterState(uint32_t, uint32_t, uint8_t);
__declspec(dllimport) NTSTATUS DbgQueryDebugFilterState(uint32_t, uint32_t);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);
__declspec(dllimport) NTSTATUS ZwOpenProcessToken(uintptr_t, uint32_t, uintptr_t *);
__declspec(dllimport) NTSTATUS ZwAdjustPrivilegesToken(
    uintptr_t, uint8_t, const void *, uint32_t, void *, uint32_t *);
__declspec(dllimport) NTSTATUS ZwClose(uintptr_t);
__declspec(dllimport) uint8_t SeSinglePrivilegeCheck(uint64_t, uint8_t);
__declspec(dllimport) uint8_t KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(uint8_t);
struct privileges {
    uint32_t count;
    struct { uint32_t low; int32_t high; uint32_t attributes; } entry;
};
_Static_assert(sizeof(struct privileges) == 16, "TOKEN_PRIVILEGES one entry");
static void unload(void *driver) { (void)driver; }
static void (*volatile unload_pointer)(void *) = unload;

static int exercise_filters(void)
{
    static const uint32_t components[] = {0, 24, 66, 101, 155};

    if (DbgSetDebugFilterState(UINT32_MAX, UINT32_MAX, 0)) return 1;
    for (unsigned int c = 0; c < sizeof(components) / sizeof(components[0]); ++c) {
        uint32_t component = components[c];

        if (DbgSetDebugFilterState(component, UINT32_MAX, 0)) return 2;
        for (unsigned int bit = 0; bit < 32; ++bit) {
            uint32_t mask = UINT32_C(1) << bit;

            if (DbgQueryDebugFilterState(component, bit) ||
                DbgSetDebugFilterState(component, bit, 0x80) ||
                DbgQueryDebugFilterState(component, bit) != 1 ||
                (bit >= 5 && DbgQueryDebugFilterState(component, mask) != 1) ||
                DbgSetDebugFilterState(component, bit, 0) ||
                DbgQueryDebugFilterState(component, bit)) return 3;
        }
    }
    if (DbgSetDebugFilterState(24, 0x800000a5, 1) ||
        DbgQueryDebugFilterState(24, 31) != 1 ||
        DbgQueryDebugFilterState(24, 7) != 1 ||
        DbgQueryDebugFilterState(24, 6) ||
        DbgSetDebugFilterState(24, 0x800000a5, 0) ||
        DbgQueryDebugFilterState(24, 0x800000a5)) return 4;
    if (DbgSetDebugFilterState(UINT32_MAX, 12, 1) ||
        DbgQueryDebugFilterState(24, 12) != 1 ||
        DbgQueryDebugFilterState(66, 12) != 1 ||
        DbgSetDebugFilterState(UINT32_MAX, 12, 0) ||
        DbgQueryDebugFilterState(24, 12)) return 5;
    if (DbgSetDebugFilterState(0xdeadbeef, 1, 1) ||
        DbgQueryDebugFilterState(101, 1) != 1 ||
        DbgQueryDebugFilterState(0xdeadbeef, 1) ||
        DbgSetDebugFilterState(0x9c, 3, 1) ||
        DbgQueryDebugFilterState(101, 3) != 1 ||
        DbgQueryDebugFilterState(0xdeadbeef, 31) != 1 ||
        DbgQueryDebugFilterState(UINT32_MAX, 0) != 1 ||
        DbgSetDebugFilterState(101, UINT32_MAX, 0)) return 6;
    if (DbgPrintEx(24, 11, (const char *)(uintptr_t)1)) return 7;
    if (DbgSetDebugFilterState(24, 11, 1)) return 8;
    if (DbgPrintEx(24, 11, "Whisky debug filter enabled delivery %u\n", 713U) != 1) return 10;
    if (DbgSetDebugFilterState(24, 11, 0)) return 9;
    DbgPrintEx(24, 11, "Whisky debug filter suppressed delivery\n");
    return 0;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    struct privileges change = {1, {20, 0, 0}}, previous = {0};
    uint32_t required = 0;
    uintptr_t token = 0;
    uint8_t *thread;
    uint8_t mode, old_irql;
    NTSTATUS denied, allowed;
    int failure;
    (void)registry;

    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_pointer;
    /* Early updates at DISPATCH_LEVEL must survive later Registry capture. */
    old_irql = KeRaiseIrqlToDpcLevel();
    NTSTATUS early = DbgSetDebugFilterState(66, 17, 1);
    KeLowerIrql(old_irql);
    if (early || DbgQueryDebugFilterState(66, 17) != 1)
        return (NTSTATUS)0xe04d0001;
    failure = exercise_filters();
    if (failure) return (NTSTATUS)(0xe04d0100U + failure);
    if (ZwOpenProcessToken(UINTPTR_MAX, 0x28, &token))
        return (NTSTATUS)0xe04d0002;
    if (ZwAdjustPrivilegesToken(token, 0, &change, sizeof(previous), &previous, &required)) {
        ZwClose(token);
        return (NTSTATUS)0xe04d0003;
    }
    __asm__ volatile("movq %%gs:0x188, %0" : "=r"(thread));
    mode = thread[0x232];
    thread[0x232] = 1;
    uint8_t has_debug = SeSinglePrivilegeCheck(20, 1);
    denied = DbgSetDebugFilterState(24, 9, 1);
    thread[0x232] = mode;
    allowed = DbgSetDebugFilterState(24, 9, 1);
    NTSTATUS restored = ZwAdjustPrivilegesToken(token, 0, &previous, 0, 0, 0);
    if (restored || has_debug || denied != (NTSTATUS)0xc0000022 || allowed ||
        DbgQueryDebugFilterState(24, 9) != 1) {
        ZwClose(token);
        return (NTSTATUS)0xe04d0004;
    }
    thread[0x232] = 1;
    has_debug = SeSinglePrivilegeCheck(20, 1);
    allowed = DbgSetDebugFilterState(24, 9, 0);
    thread[0x232] = mode;
    ZwClose(token);
    if (!has_debug || allowed || DbgQueryDebugFilterState(24, 9))
        return (NTSTATUS)0xe04d0005;
    return 0;
}
