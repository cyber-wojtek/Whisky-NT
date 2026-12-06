/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

typedef uint8_t UCHAR;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;

#define NULL ((void *)0)

void *memset(void *destination, int value, uint64_t length)
{
    UCHAR *bytes = destination;

    for (uint64_t index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}

struct rtl_bitmap {
    ULONG size_of_bitmap;
    ULONG reserved;
    ULONG *buffer;
};

static ULONG bits[1];
static struct rtl_bitmap bitmap;
static volatile uint64_t force_base_relocation = (uint64_t)(uintptr_t)bits;

__declspec(dllimport) void RtlInitializeBitMap(struct rtl_bitmap *bitmap,
                                               ULONG *buffer,
                                               ULONG size_of_bitmap);
__declspec(dllimport) void RtlClearAllBits(struct rtl_bitmap *bitmap);
__declspec(dllimport) void RtlSetBits(struct rtl_bitmap *bitmap,
                                      ULONG starting_index,
                                      ULONG number_to_set);
__declspec(dllimport) ULONG RtlFindSetBits(struct rtl_bitmap *bitmap,
                                           ULONG number_to_find,
                                           ULONG hint_index);
__declspec(dllimport) NTSTATUS ZwQuerySystemInformationEx(
    ULONG information_class, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length, ULONG *return_length);
__declspec(dllimport) void RtlInitializeRangeList(void *range_list);
__declspec(dllimport) NTSTATUS RtlAddRange(
    void *range_list, uint64_t start, uint64_t end, UCHAR attributes,
    ULONG flags, void *user_data, void *owner);
__declspec(dllimport) void RtlFreeRangeList(void *range_list);
__declspec(dllimport) void RtlRunOnceInitialize(uint64_t *run_once);
__declspec(dllimport) NTSTATUS RtlRunOnceBeginInitialize(
    uint64_t *run_once, ULONG flags, uint64_t *context);
__declspec(dllimport) NTSTATUS RtlRunOnceComplete(
    uint64_t *run_once, ULONG flags, uint64_t context);
__declspec(dllimport) NTSTATUS RtlRunOnceExecuteOnce(
    uint64_t *run_once,
    UCHAR (*init_routine)(uint64_t *run_once, void *parameter,
                          void **context),
    void *parameter, void **context);
__declspec(dllimport) NTSTATUS NtQuerySystemInformationEx(
    ULONG information_class, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length, ULONG *return_length);

static ULONG run_once_callback_count;
static UCHAR run_once_callback_success = 1;

static UCHAR run_once_initializer(uint64_t *run_once, void *parameter,
                                  void **context)
{
    (void)run_once;
    ++run_once_callback_count;
    *context = parameter;
    return run_once_callback_success;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    (void)driver_object;
    (void)registry_path;
    (void)force_base_relocation;

    RtlInitializeBitMap(&bitmap, bits, 16);
    RtlClearAllBits(&bitmap);
    RtlSetBits(&bitmap, 5, 3);
    if (RtlFindSetBits(&bitmap, 2, 5) != 5)
        return (NTSTATUS)0xc0020001;

    RtlClearAllBits(&bitmap);
    RtlSetBits(&bitmap, 0, 2);
    RtlSetBits(&bitmap, 10, 2);
    if (RtlFindSetBits(&bitmap, 2, 10) != 10)
        return (NTSTATUS)0xc0020002;
    if (RtlFindSetBits(&bitmap, 2, 16) != 0)
        return (NTSTATUS)0xc0020003;

    RtlClearAllBits(&bitmap);
    RtlSetBits(&bitmap, 12, 4);
    if (RtlFindSetBits(&bitmap, 3, 14) != 12)
        return (NTSTATUS)0xc0020004;

    if (RtlFindSetBits(&bitmap, 0, 9) != 8)
        return (NTSTATUS)0xc0020005;
    RtlClearAllBits(&bitmap);
    if (RtlFindSetBits(&bitmap, 1, 0) != UINT32_MAX)
        return (NTSTATUS)0xc0020006;

    struct {
        int32_t partition_id;
        uint8_t component;
        uint8_t domain;
        uint8_t subdomain;
        uint8_t reserved;
        uint64_t boot_identifier;
        uint64_t reserved2;
    } firmware_query = {
        .partition_id = -1,
        .component = 1,
    };
    ULONG firmware_flag = UINT32_MAX;
    ULONG returned_length = 0;
    NTSTATUS status = ZwQuerySystemInformationEx(
        0xb4, &firmware_query, sizeof(firmware_query), &firmware_flag,
        sizeof(firmware_flag), &returned_length);
    if (status || firmware_flag != 0 || returned_length != sizeof(firmware_flag))
        return (NTSTATUS)0xc0020007;
    status = ZwQuerySystemInformationEx(
        0xb4, &firmware_query, sizeof(firmware_query) - 1, &firmware_flag,
        sizeof(firmware_flag), &returned_length);
    if (status != (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020008;

    ULONG relationship = 1;
    returned_length = 0;
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship), NULL, 0,
                                        &returned_length);
    if (status != (NTSTATUS)0xc0000004 || returned_length < 48 ||
        returned_length % 16)
        return (NTSTATUS)0xc0020009;
    uint8_t numa_relationship[256] = {};
    status = NtQuerySystemInformationEx(0x6b, &relationship,
                                        sizeof(relationship),
                                        numa_relationship,
                                        sizeof(numa_relationship),
                                        &returned_length);
    if (status || returned_length < 48 ||
        *(ULONG *)numa_relationship != 1 ||
        *(ULONG *)(numa_relationship + 4) != returned_length ||
        *(ULONG *)(numa_relationship + 8) != 0 ||
        *(uint16_t *)(numa_relationship + 30) != 1 ||
        *(uint16_t *)(numa_relationship + 40) != 0 ||
        *(uint64_t *)(numa_relationship + 32) == 0)
        return (NTSTATUS)0xc002000a;

    struct {
        uint64_t forward;
        uint64_t backward;
        uint64_t lock_and_count;
        ULONG generation;
    } range_list;
    RtlInitializeRangeList(&range_list);
    if (RtlAddRange(&range_list, 0x100, 0x1ff, 0, 1, NULL, NULL) != 0 ||
        RtlAddRange(&range_list, 0x300, 0x3ff, 0, 1, NULL, NULL) != 0)
        return (NTSTATUS)0xc002000b;
    if (RtlAddRange(&range_list, 0x180, 0x280, 0, 0, NULL, NULL) !=
        (NTSTATUS)0xc0000282)
        return (NTSTATUS)0xc002000c;
    if (RtlAddRange(&range_list, 0x400, 0x3ff, 0, 1, NULL, NULL) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc002000d;
    RtlFreeRangeList(&range_list);
    if (range_list.forward != (uint64_t)(uintptr_t)&range_list ||
        range_list.backward != (uint64_t)(uintptr_t)&range_list)
        return (NTSTATUS)0xc002000e;

    uint64_t run_once = 0;
    void *run_once_context = (void *)(uintptr_t)0x123450;
    RtlRunOnceInitialize(&run_once);
    if (RtlRunOnceBeginInitialize(&run_once, 1, NULL) !=
        (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc002000f;
    run_once_callback_count = 0;
    run_once_callback_success = 0;
    if (RtlRunOnceExecuteOnce(&run_once, run_once_initializer,
                              (void *)(uintptr_t)0x123450,
                              &run_once_context) !=
        (NTSTATUS)0xc0000001 || run_once != 0 || run_once_callback_count != 1)
        return (NTSTATUS)0xc0020010;
    run_once_callback_success = 1;
    if (RtlRunOnceExecuteOnce(&run_once, run_once_initializer,
                              (void *)(uintptr_t)0xabcdef0,
                              &run_once_context) != 0 ||
        run_once != 0xabcdef2 || run_once_callback_count != 2)
        return (NTSTATUS)0xc0020011;
    run_once_context = NULL;
    if (RtlRunOnceExecuteOnce(&run_once, run_once_initializer,
                              (void *)(uintptr_t)0x987650,
                              &run_once_context) != 0 ||
        run_once_context != (void *)(uintptr_t)0xabcdef0 ||
        run_once_callback_count != 2)
        return (NTSTATUS)0xc0020012;

    RtlRunOnceInitialize(&run_once);
    uint64_t completed_context = 0;
    if (RtlRunOnceBeginInitialize(&run_once, 2, NULL) != 0x103 ||
        run_once != 3 || RtlRunOnceComplete(&run_once, 2, 0x765430) != 0 ||
        run_once != 0x765432 ||
        RtlRunOnceBeginInitialize(&run_once, 0, &completed_context) != 0 ||
        completed_context != 0x765430)
        return (NTSTATUS)0xc0020013;
    return 0;
}
