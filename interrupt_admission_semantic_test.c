/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint8_t (*INTERRUPT_SERVICE)(void *, void *);

struct connect_line {
    uint32_t version;
    void *pdo;
    void **interrupt_object;
    INTERRUPT_SERVICE service_routine;
    void *service_context;
    uint64_t *spin_lock;
    uint8_t synchronize_irql;
};

struct disconnect_interrupt {
    uint32_t version;
    void *connection_context;
};

_Static_assert(offsetof(struct connect_line, synchronize_irql) == 0x30, "x64 line ABI");
_Static_assert(offsetof(struct disconnect_interrupt, connection_context) == 8,
               "x64 disconnect ABI");

__declspec(dllimport) NTSTATUS IoConnectInterruptEx(struct connect_line *);
__declspec(dllimport) void IoDisconnectInterruptEx(struct disconnect_interrupt *);
__declspec(dllimport) NTSTATUS IoReportDetectedDevice(void *, uint32_t, uint32_t,
    uint32_t, void *, void *, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);

static volatile uint32_t interrupt_count;

static uint8_t interrupt_service(void *interrupt, void *context)
{
    if (interrupt && context == (const void *)&interrupt_count)
        __atomic_add_fetch(&interrupt_count, 1, __ATOMIC_RELAXED);
    return 0;
}

static INTERRUPT_SERVICE volatile service_routine = interrupt_service;

static void unload(void *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    const NTSTATUS invalid_parameter = (NTSTATUS)0xc000000d;
    struct disconnect_interrupt disconnect = { .version = 2 };
    void *interrupt = driver;
    void *pdo = NULL;
    struct connect_line connect = {
        .version = 2,
        .interrupt_object = &interrupt,
        .service_routine = service_routine,
        .service_context = (void *)&interrupt_count,
    };
    NTSTATUS status;

    (void)registry_path;
    status = IoConnectInterruptEx(&connect);
    if (status != invalid_parameter || interrupt)
        return (NTSTATUS)0xe0010701;

    status = IoReportDetectedDevice(driver, 0xffffffff, 0, 0, NULL, NULL, 0, &pdo);
    if (status < 0)
        return status;
    if (!pdo)
        return (NTSTATUS)0xe0010702;

    interrupt = driver;
    connect.pdo = pdo;
    status = IoConnectInterruptEx(&connect);
    if (status >= 0 && interrupt) {
        disconnect.connection_context = interrupt;
        IoDisconnectInterruptEx(&disconnect);
    }
    IoDeleteDevice(pdo);
    if (status != invalid_parameter || interrupt ||
        __atomic_load_n(&interrupt_count, __ATOMIC_RELAXED))
        return (NTSTATUS)0xe0010703;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload;
    return 0;
}
