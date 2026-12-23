/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
};

__declspec(dllimport) uint32_t RtlComputeCrc32(
    uint32_t partial_crc, const void *buffer, uint32_t length);

static void unload(struct driver_object *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(struct driver_object *) = unload;

int32_t DriverEntry(struct driver_object *driver, void *registry)
{
    static const char check[] = "123456789";
    uint8_t buffer[514];
    uint32_t crc;

    (void)registry;
    if (RtlComputeCrc32(0x13579bdfU, 0, 0) != 0x13579bdfU)
        return 0xc0012b01U;
    if (RtlComputeCrc32(0, check, 9) != 0xcbf43926U)
        return 0xc0012b02U;
    for (unsigned int i = 0; i < 513; ++i)
        buffer[i + 1] = (uint8_t)(i * 37 + 11);
    if (RtlComputeCrc32(0x13579bdfU, buffer + 1, 513) != 0x1d95ca75U)
        return 0xc0012b03U;
    crc = RtlComputeCrc32(0x13579bdfU, buffer + 1, 17);
    if (RtlComputeCrc32(crc, buffer + 18, 496) != 0x1d95ca75U)
        return 0xc0012b04U;
    driver->unload = unload_pointer;
    return 0;
}
