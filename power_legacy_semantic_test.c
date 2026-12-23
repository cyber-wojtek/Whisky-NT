#include <stdint.h>

typedef int32_t NTSTATUS;
typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) void PoStartNextPowerIrp(void *irp);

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
        return 0xc0010b01;
    PoStartNextPowerIrp(0);
    PoStartNextPowerIrp(driver);
    return 0;
}
