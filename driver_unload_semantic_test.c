/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

typedef int32_t NTSTATUS;

struct unicode_string {
    uint16_t length, maximum_length;
    const uint16_t *buffer;
};

__declspec(dllimport) NTSTATUS ZwUnloadDriver(const struct unicode_string *);

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = unload;

#ifdef WHISKY_UNLOAD_TEST_PNP
static NTSTATUS add_device(void *driver, void *device)
{
    (void)driver;
    (void)device;
    return 0;
}

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    uint8_t *extension = *(void **)((uint8_t *)driver + 0x30);

    (void)registry_path;
    *(void **)(extension + 8) = (void *)add_device;
    *(void **)((uint8_t *)driver + 0x68) = (void *)relocation_anchor;
    return 0;
}
#else
NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    static const uint16_t service[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Null";
    static const uint16_t absent[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WhiskyMissingDriver";
    static const uint16_t pnp[] =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WhiskyUnloadPnp";
    static const struct unicode_string null_key = {
        sizeof(service) - sizeof(uint16_t), sizeof(service), service,
    };
    static const struct unicode_string missing_key = {
        sizeof(absent) - sizeof(uint16_t), sizeof(absent), absent,
    };
    static const struct unicode_string pnp_key = {
        sizeof(pnp) - sizeof(uint16_t), sizeof(pnp), pnp,
    };
    NTSTATUS status;

    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)relocation_anchor;
    if (ZwUnloadDriver(&missing_key) != (NTSTATUS)0xc0000034)
        return (NTSTATUS)0xc0024401;
    if (ZwUnloadDriver(&pnp_key) != (NTSTATUS)0xc0000010)
        return (NTSTATUS)0xc0024403;
    status = ZwUnloadDriver(&null_key);
    if (status)
        return status;
    if (ZwUnloadDriver(&null_key) != (NTSTATUS)0xc0000034)
        return (NTSTATUS)0xc0024402;
    return 0;
}
#endif
