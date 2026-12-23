#include <stdint.h>

typedef int32_t NTSTATUS;
typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) void *IoAllocateIrp(uint8_t stack_size,
                                          uint8_t charge_quota);
__declspec(dllimport) void IoFreeIrp(void *irp);
__declspec(dllimport) void IoReuseIrp(void *irp, NTSTATUS status);
__declspec(dllimport) void *IoGetRequestorProcess(void *irp);
__declspec(dllimport) uint32_t IoGetRequestorProcessId(void *irp);
__declspec(dllimport) uint32_t IoGetIoPriorityHint(void *irp);
__declspec(dllimport) void IoSetMasterIrpStatus(void *irp, NTSTATUS status);
__declspec(dllimport) uint8_t IoIs32bitProcess(void *irp);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) void *PsGetCurrentProcessId(void);
__declspec(dllimport) void *PsGetCurrentProcess(void);
__declspec(dllimport) NTSTATUS IoGetActivityIdIrp(void *irp,
                                                  uint8_t activity_id[16]);
__declspec(dllimport) NTSTATUS IoSetActivityIdIrp(void *irp,
                                                  const uint8_t activity_id[16]);

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
}
static void (*volatile relocation_anchor)(DRIVER_OBJECT *) = unload;

static int equal_id(const uint8_t left[16], const uint8_t right[16])
{
    for (unsigned int index = 0; index < 16; ++index)
        if (left[index] != right[index])
            return 0;
    return 1;
}

static NTSTATUS check_requestor_selectors(uint8_t *irp)
{
    static _Alignas(8) uint8_t tagged_process[0x588 + 1];
    static uint16_t wow64_state[5];
    static void *requestor_thread[0x228 / sizeof(void *)];
    void *process = tagged_process + 1;
    void *wow64 = wow64_state;
    uint32_t process_id = 0x12345678;

    __builtin_memcpy(tagged_process + 1 + 0x440, &process_id, sizeof(process_id));
    __builtin_memcpy(tagged_process + 1 + 0x580, &wow64, sizeof(wow64));
    requestor_thread[0xb8 / sizeof(void *)] = process;
    requestor_thread[0x220 / sizeof(void *)] = 0;

    *(void **)(irp + 0x98) = requestor_thread;
    irp[0x40] = 1;
    if (IoGetRequestorProcess(irp) || IoGetRequestorProcessId(irp) ||
        IoIs32bitProcess(irp))
        return 0xc001070bU;
    irp[0x46] = 1;
    wow64_state[4] = 0x014c;
    if (IoGetRequestorProcess(irp) != process ||
        IoGetRequestorProcessId(irp) != process_id || !IoIs32bitProcess(irp))
        return 0xc001070cU;
    irp[0x46] = 2;
    if (IoGetRequestorProcess(irp) || IoGetRequestorProcessId(irp) ||
        IoIs32bitProcess(irp))
        return 0xc001070dU;

    *(uint32_t *)(irp + 0x10) = 0x2000;
    *(uintptr_t *)(irp + 0x58) = (uintptr_t)process | 6;
    *(void **)(irp + 0x98) = 0;
    wow64_state[4] = 0x01c4;
    if (IoGetRequestorProcess(irp) != process ||
        IoGetRequestorProcessId(irp) != process_id || !IoIs32bitProcess(irp))
        return 0xc001070eU;
    wow64_state[4] = 0x8664;
    if (IoIs32bitProcess(irp))
        return 0xc001070fU;
    wow64_state[4] = 0x014c;
    irp[0x40] = 0;
    if (IoIs32bitProcess(irp))
        return 0xc0010710U;
    irp[0x40] = 1;
    *(uintptr_t *)(irp + 0x58) = 6;
    if (IoGetRequestorProcess(irp) || IoGetRequestorProcessId(irp) ||
        IoIs32bitProcess(irp))
        return 0xc0010711U;

    *(uint32_t *)(irp + 0x10) = 0;
    *(uintptr_t *)(irp + 0x58) = 0;
    irp[0x40] = 0;
    irp[0x46] = 0;
    return 0;
}

static NTSTATUS check_priority_and_master_status(uint8_t *irp)
{
    static uint64_t thread[(0x550 + 8) / sizeof(uint64_t)];
    uint32_t *flags = (uint32_t *)(irp + 0x10);
    uint32_t *status = (uint32_t *)(irp + 0x30);
    void **requestor = (void **)(irp + 0x98);

    *flags = 0;
    if (IoGetIoPriorityHint(irp) != 2)
        return 0xc0010712U;
    *flags = 1U << 17;
    if (IoGetIoPriorityHint(irp) != 0)
        return 0xc0010713U;
    *requestor = thread;
    thread[0x550 / sizeof(uint64_t)] = 1;
    if (IoGetIoPriorityHint(irp) != 2)
        return 0xc0010714U;
    *flags = 5U << 17;
    if (IoGetIoPriorityHint(irp) != 4)
        return 0xc0010715U;
    *requestor = 0;
    *flags = 0;

    *status = 0;
    IoSetMasterIrpStatus(irp, 0x40000035U);
    if (*status)
        return 0xc0010716U;
    *status = 0x40000035U;
    IoSetMasterIrpStatus(irp, 0);
    if (*status)
        return 0xc0010717U;
    IoSetMasterIrpStatus(irp, 0xc0000022U);
    IoSetMasterIrpStatus(irp, 0xc0000001U);
    if (*status != 0xc0000022U)
        return 0xc0010718U;
    IoSetMasterIrpStatus(irp, 0x80000016U);
    IoSetMasterIrpStatus(irp, 0xc0000001U);
    if (*status != 0x80000016U)
        return 0xc0010719U;
    *status = 0;
    return 0;
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    static const uint8_t expected[16] = {
        0x6f, 0x51, 0x82, 0x34, 0xa1, 0x76, 0x4b, 0x90,
        0xb3, 0xc7, 0x5d, 0x29, 0xe4, 0x18, 0x06, 0xfa,
    };
    uint8_t actual[16] = {0};
    void *irp;
    NTSTATUS status;

    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload)
        return 0xc0010701U;
    irp = IoAllocateIrp(1, 0);
    if (!irp)
        return 0xc0010702U;
    if (IoIs32bitProcess(0)) {
        IoFreeIrp(irp);
        return 0xc0010709U;
    }
    if (IoGetRequestorProcess(irp) || IoGetRequestorProcessId(irp)) {
        IoFreeIrp(irp);
        return 0xc0010707U;
    }
    *(void **)((uint8_t *)irp + 0x98) = KeGetCurrentThread();
    ((uint8_t *)irp)[0x46] = 0;
    if (IoGetRequestorProcess(irp) != PsGetCurrentProcess() ||
        IoGetRequestorProcessId(irp) != (uint32_t)(uintptr_t)PsGetCurrentProcessId()) {
        IoFreeIrp(irp);
        return 0xc0010708U;
    }
    ((uint8_t *)irp)[0x40] = 1;
    if (IoIs32bitProcess(irp)) {
        IoFreeIrp(irp);
        return 0xc001070aU;
    }
    status = check_requestor_selectors(irp);
    if (!status)
        status = check_priority_and_master_status(irp);
    if (status) {
        IoFreeIrp(irp);
        return status;
    }
    if ((uint32_t)IoGetActivityIdIrp(irp, actual) != 0xc0000225U) {
        IoFreeIrp(irp);
        return 0xc0010703U;
    }
    if (IoSetActivityIdIrp(irp, expected) ||
        IoGetActivityIdIrp(irp, actual) || !equal_id(actual, expected)) {
        IoFreeIrp(irp);
        return 0xc0010704U;
    }
    void *activity_extension = *(void **)((uint8_t *)irp + 0xc8);
    IoReuseIrp(irp, 0);
    if (*(void **)((uint8_t *)irp + 0xc8) != activity_extension ||
        IoGetActivityIdIrp(irp, actual) || !equal_id(actual, expected)) {
        IoFreeIrp(irp);
        return 0xc0010705U;
    }
    IoReuseIrp(irp, 0);
    if (*(void **)((uint8_t *)irp + 0xc8) != activity_extension ||
        IoGetActivityIdIrp(irp, actual) || !equal_id(actual, expected)) {
        IoFreeIrp(irp);
        return 0xc0010706U;
    }
    IoFreeIrp(irp);
    return 0;
}
