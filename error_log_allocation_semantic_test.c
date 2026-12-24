#include <stdint.h>
#include <stddef.h>

#ifndef WHISKY_ERROR_LOG_EXPECTED_STATE
#define WHISKY_ERROR_LOG_EXPECTED_STATE 0
#endif

typedef int32_t NTSTATUS;

__declspec(dllimport) void *IoAllocateErrorLogEntry(void *object, uint8_t size);
__declspec(dllimport) void IoWriteErrorLogEntry(void *entry);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *driver, uint32_t extension_size, void *name, uint32_t device_type,
    uint32_t characteristics, uint8_t exclusive, void **device_out);
__declspec(dllimport) void IoDeleteDevice(void *device);

static void *relocation_target;
static volatile uintptr_t relocation_anchor = (uintptr_t)&relocation_target;

static void release_test_entry(void *entry)
{
    IoWriteErrorLogEntry(entry);
}

static void DriverUnload(void *driver)
{
    (void)driver;
}

static int verify_entry(void *entry, void *device, void *driver,
                        uint16_t expected_size)
{
    const uint8_t *header = (const uint8_t *)entry - 0x30;

    if (*(const uint16_t *)header != 0x0b ||
        *(const uint16_t *)(header + 2) != expected_size ||
        *(void * const *)(header + 0x18) != device ||
        *(void * const *)(header + 0x20) != driver)
        return 0;
    for (unsigned index = 4; index < 0x18; ++index)
        if (header[index])
            return 0;
    for (unsigned index = 0; index < expected_size - 0x30; ++index)
        if (((const uint8_t *)entry)[index])
            return 0;
    return 1;
}

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    void *device = NULL;
    void *entry_48;
    void *entry_49;
    void *entry_240;
    unsigned int queued_entries = 0;
    uint16_t invalid_type = 2;
    NTSTATUS status;

    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = DriverUnload;
    if (!relocation_anchor)
        return (NTSTATUS)0xc0020800;
    if (IoAllocateErrorLogEntry(NULL, 0x30) != NULL ||
        IoAllocateErrorLogEntry(&invalid_type, 0x30) != NULL ||
        IoAllocateErrorLogEntry(driver, 0x2f) != NULL ||
        IoAllocateErrorLogEntry(driver, 0xf1) != NULL)
        return (NTSTATUS)0xc0020801;

    entry_48 = IoAllocateErrorLogEntry(driver, 0x30);
    if (!entry_48 || !verify_entry(entry_48, NULL, driver, 0x60))
        return (NTSTATUS)0xc0020802;
    release_test_entry(entry_48);

    entry_49 = IoAllocateErrorLogEntry(driver, 0x31);
    if (!entry_49 || !verify_entry(entry_49, NULL, driver, 0x68))
        return (NTSTATUS)0xc0020803;
    release_test_entry(entry_49);

    entry_240 = IoAllocateErrorLogEntry(driver, 0xf0);
    if (!entry_240 || !verify_entry(entry_240, NULL, driver, 0x120))
        return (NTSTATUS)0xc0020804;
    release_test_entry(entry_240);

    status = IoCreateDevice(driver, 0, NULL, 3, 0, 0, &device);
    if (status < 0 || !device)
        return status < 0 ? status : (NTSTATUS)0xc0020805;
    entry_49 = IoAllocateErrorLogEntry(device, 0x31);
    if (!entry_49 || !verify_entry(entry_49, device, driver, 0x68)) {
        IoDeleteDevice(device);
        return (NTSTATUS)0xc0020806;
    }
    release_test_entry(entry_49);
    IoDeleteDevice(device);

    /* With EventLog enabled, native IoWriteErrorLogEntry transfers the
     * allocation and object references to its asynchronous error-log queue. */
    entry_48 = IoAllocateErrorLogEntry(driver, 0x30);
    if (!entry_48 || !verify_entry(entry_48, NULL, driver, 0x60))
        return (NTSTATUS)0xc0020807;
    IoWriteErrorLogEntry(entry_48);

    for (; queued_entries < 1500; ++queued_entries) {
        void *entry = IoAllocateErrorLogEntry(driver, 0xf0);

        if (!entry)
            break;
        IoWriteErrorLogEntry(entry);
    }
#if WHISKY_ERROR_LOG_EXPECTED_STATE == 1
    if (queued_entries != 1500)
        return (NTSTATUS)0xc0020808;
#else
    if (queued_entries < 1400 || queued_entries == 1500)
        return (NTSTATUS)0xc0020809;
#endif
    return 0;
}
