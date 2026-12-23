#include <stdint.h>

typedef uint32_t NTSTATUS;
#define STATUS_SUCCESS 0U
#define STATUS_INVALID_HANDLE 0xc0000008U
#define NULL ((void *)0)

typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) NTSTATUS WmiTraceMessage(
    uint64_t logger_handle, uint32_t message_flags,
    const void *message_guid, uint16_t message_number, ...);
__declspec(dllimport) NTSTATUS WmiTraceMessageVa(
    uint64_t logger_handle, uint32_t message_flags,
    const void *message_guid, uint16_t message_number, void *argument_list);

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(DRIVER_OBJECT *) = unload;

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload)
        return 0xc0010301U;
    if (WmiTraceMessage(UINT64_C(0xffff), 0x2b, NULL, 0) !=
            STATUS_INVALID_HANDLE ||
        WmiTraceMessage(UINT64_C(0xffff), 0xffffffffU,
                        (const void *)(uintptr_t)1, 0xffff, 1, 2, 3, 4) !=
            STATUS_INVALID_HANDLE ||
        WmiTraceMessageVa(UINT64_C(0xffff), 0,
                          (const void *)(uintptr_t)1, 0xffff,
                          (void *)(uintptr_t)1) != STATUS_INVALID_HANDLE)
        return 0xc0010302U;
    return STATUS_SUCCESS;
}
