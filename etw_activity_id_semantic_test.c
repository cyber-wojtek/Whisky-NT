#include <stdint.h>

typedef int32_t NTSTATUS;
typedef struct driver_object {
    uint8_t padding[0x68];
    void (*unload)(struct driver_object *);
} DRIVER_OBJECT;

__declspec(dllimport) NTSTATUS EtwActivityIdControl(uint32_t control_code,
                                                    void *activity_id);

__declspec(dllimport) uint8_t *KeGetCurrentThread(void);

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

#ifdef WHISKY_TEST_ACTIVITY_TEB
static NTSTATUS check_eligible(void)
{
    uint8_t first[16], second[16], current[16], previous[16], swap_id[16];
    static const uint8_t explicit_id[16] = {
        0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    };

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
        !equal_id(swap_id, explicit_id) ||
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
#endif

static NTSTATUS check_ineligible(void)
{
    static const uint8_t marker[16] = { 0x58, 0x79 };
    uint8_t id[16] = { 0x58, 0x79 };
    uint8_t created[16];

    for (uint32_t code = 0; code <= 6; ++code) {
        if (code == 3)
            continue;
        if ((uint32_t)EtwActivityIdControl(code, id) != 0xc00000bbU ||
            !equal_id(id, marker))
            return 0xc0010610U + code;
    }
    if (EtwActivityIdControl(3, created) || EtwActivityIdControl(3, id) ||
        equal_id(created, id))
        return 0xc0010617U;
    return 0;
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry)
{
    uint8_t *thread = KeGetCurrentThread();
    void *volatile *teb = (void *volatile *)(thread + 0xf0);
    NTSTATUS status;

    (void)registry;
    driver->unload = unload;
    if (relocation_anchor != unload || *teb)
        return 0xc0010601U;
    status = check_ineligible();
#ifdef WHISKY_TEST_ACTIVITY_TEB
    volatile uint32_t *flags = (volatile uint32_t *)(thread + 0x74);
    volatile uint8_t *index = thread + 0x24a;
    uint32_t saved_flags = *flags;
    uint8_t saved_index = *index;
    uint8_t initial[16], id[16];

    if (status || (saved_flags & 0x400) || saved_index == 1)
        return status ? status : (NTSTATUS)0xc0010618U;
    *teb = (void *)(uintptr_t)0x30000000;
    *flags |= 0x400;
    status = check_ineligible();
    *flags = saved_flags;
    if (!status) {
        *index = 1;
        status = check_ineligible();
        *index = saved_index;
    }
    if (!status) {
        if (EtwActivityIdControl(1, initial))
            status = 0xc0010619U;
        else
            for (unsigned i = 0; i < 16; ++i)
                if (initial[i] != 0x71)
                    status = 0xc001061aU;
    }
    if (!status) {
        status = check_eligible();
        if (EtwActivityIdControl(2, initial) || EtwActivityIdControl(1, id) ||
            !equal_id(id, initial))
            status = 0xc001061bU;
    }
    *teb = (void *)(uintptr_t)UINT64_MAX;
    if (!status && (uint32_t)EtwActivityIdControl(1, id) != 0xc0000005U)
        status = 0xc001061cU;
    *teb = 0;
#endif
    return status;
}
