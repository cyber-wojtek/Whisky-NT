/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

struct unicode_string {
    uint16_t length;
    uint16_t maximum_length;
    uint16_t *buffer;
};

struct exception_record {
    uint32_t code;
    uint32_t flags;
    struct exception_record *nested_record;
    void *address;
    uint32_t parameter_count;
    uint32_t padding;
    uint64_t information[15];
};

struct exception_pointers {
    struct exception_record *record;
    void *context;
};

typedef void (*breakpoint_routine)(void);

__declspec(dllimport) void DbgBreakPoint(void);
__declspec(dllimport) breakpoint_routine MmGetSystemRoutineAddress(
    const struct unicode_string *name);
void *_exception_info(void);

static void *volatile image_anchor = (void *)&image_anchor;
static volatile unsigned int observations;

static long breakpoint_filter(struct exception_pointers *pointers,
                              breakpoint_routine routine)
{
    const struct exception_record *record = pointers->record;
    uint64_t *rip = (uint64_t *)((uint8_t *)pointers->context + 0xf8);
    uint64_t breakpoint = (uint64_t)routine + 4;

    if (record->code != 0x80000003 || record->address != (void *)breakpoint ||
        record->parameter_count != 1 || record->information[0] ||
        *rip != breakpoint)
        return 1;
    ++observations;
    ++*rip;
    return -1;
}

static void unload(void *driver)
{
    (void)driver;
}

int32_t DriverEntry(void *driver, void *registry)
{
    static uint16_t name[] = {
        'D', 'b', 'g', 'B', 'r', 'e', 'a', 'k', 'P', 'o', 'i', 'n', 't', 0,
    };
    struct unicode_string string = {
        sizeof(name) - sizeof(name[0]), sizeof(name), name,
    };
    breakpoint_routine routine;

    (void)registry;
    if (image_anchor != (void *)&image_anchor)
        return (int32_t)0xc0020280U;
    routine = MmGetSystemRoutineAddress(&string);
    if (!routine || routine != DbgBreakPoint)
        return (int32_t)0xc0020281U;

    __try {
        DbgBreakPoint();
        routine();
    } __except (breakpoint_filter(_exception_info(), routine)) {
        return (int32_t)0xc0020282U;
    }

    if (observations != 2)
        return (int32_t)0xc0020283U;
    *(void **)((uint8_t *)driver + 0x68) = unload;
    return 0;
}
