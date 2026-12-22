// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef int32_t NTSTATUS;
typedef NTSTATUS (*power_setting_callback)(
    const uint8_t *setting_guid, const void *value,
    uint32_t value_length, void *context);

__declspec(dllimport) NTSTATUS PoRegisterPowerSettingCallback(
    void *device_object, const uint8_t *setting_guid,
    power_setting_callback callback, void *context, void **handle);
__declspec(dllimport) NTSTATUS PoUnregisterPowerSettingCallback(void *handle);

static const uint8_t test_guid[16] = {
    0x6a, 0x30, 0xa4, 0x12, 0x75, 0x2b, 0x41, 0x4c,
    0x91, 0x83, 0x54, 0x67, 0x22, 0x10, 0x9a, 0xe0,
};

static const uint8_t reserved_guid[16] = {
    0x0e, 0xc2, 0x84, 0x2b, 0x23, 0xad, 0xdf, 0x4d,
    0x93, 0xdb, 0x05, 0xff, 0xbd, 0x7e, 0xfc, 0xa5,
};

static NTSTATUS test_callback(const uint8_t *setting_guid, const void *value,
                              uint32_t value_length, void *context)
{
    (void)setting_guid;
    (void)value;
    (void)value_length;
    (void)context;
    return 0;
}

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = unload;

NTSTATUS DriverEntry(void *driver, void *registry)
{
    void *first_handle = 0;
    void *second_handle = 0;
    void (*callback)(void) = 0;
    (void)registry;

    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020b00;

    if (PoRegisterPowerSettingCallback(0, test_guid, test_callback, 0,
                                       &first_handle) != 0 ||
        !first_handle)
        return (NTSTATUS)0xc0020b01;
    if (PoRegisterPowerSettingCallback(0, test_guid, test_callback, 0,
                                       &second_handle) != 0 ||
        !second_handle || second_handle == first_handle)
        return (NTSTATUS)0xc0020b02;
    if (PoUnregisterPowerSettingCallback(first_handle) != 0 ||
        PoUnregisterPowerSettingCallback(first_handle) !=
            (NTSTATUS)0xc000000d ||
        PoUnregisterPowerSettingCallback(second_handle) != 0)
        return (NTSTATUS)0xc0020b03;

    if (PoRegisterPowerSettingCallback((void *)(uintptr_t)1, test_guid,
                                       test_callback, 0, &first_handle) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020b04;
    if (PoRegisterPowerSettingCallback(0, reserved_guid, test_callback, 0,
                                       &first_handle) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020b05;
    if (PoRegisterPowerSettingCallback(0, test_guid,
                                       (power_setting_callback)callback, 0,
                                       &first_handle) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020b06;

    /* A null Handle is valid. Image teardown owns this subscription. */
    if (PoRegisterPowerSettingCallback(0, test_guid, test_callback, 0, 0) != 0)
        return (NTSTATUS)0xc0020b07;

    return 0;
}
