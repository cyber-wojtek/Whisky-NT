#include <stdint.h>

typedef int32_t NTSTATUS;
typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) NTSTATUS EtwActivityIdControl(uint32_t control_code,
                                                    void *activity_id);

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

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    uint8_t first[16], second[16], current[16], previous[16], swap_id[16];
    static const uint8_t explicit_id[16] = {
        0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    };

    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload)
        return 0xc0010601U;
    if (EtwActivityIdControl(3, first) || EtwActivityIdControl(3, second) ||
        equal_id(first, second))
        return 0xc0010602U;
    if (EtwActivityIdControl(2, (void *)explicit_id) ||
        EtwActivityIdControl(1, current) || !equal_id(current, explicit_id))
        return 0xc0010603U;
    for (unsigned int index = 0; index < 16; ++index)
        swap_id[index] = first[index];
    if (EtwActivityIdControl(4, swap_id) ||
        EtwActivityIdControl(1, current) || !equal_id(current, first) ||
        equal_id(swap_id, first) ||
        EtwActivityIdControl(1, previous) || !equal_id(previous, first))
        return 0xc0010604U;
    if (EtwActivityIdControl(5, second) || !equal_id(second, first) ||
        EtwActivityIdControl(1, current) || equal_id(current, previous))
        return 0xc0010605U;
    if ((uint32_t)EtwActivityIdControl(0, current) != 0xc000000dU ||
        (uint32_t)EtwActivityIdControl(1, 0) != 0xc000000dU)
        return 0xc0010606U;
    return 0;
}
