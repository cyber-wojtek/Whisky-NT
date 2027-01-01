#include <stdint.h>
#include <stddef.h>

typedef uint8_t UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONGLONG;
typedef int32_t NTSTATUS;

void *memset(void *destination, int value, uint64_t length)
{
    UCHAR *bytes = destination;
    for (uint64_t index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}

struct hal_dispatch_table {
    ULONG version;
    ULONG padding;
    void *routines[64];
};
struct hal_private_dispatch_table {
    ULONG version;
    ULONG padding;
    void *routines[153];
};

struct hal_acpi_interface {
    ULONG signature;
    ULONG version;
    void *callbacks[4];
};

struct hal_acpi_dispatch {
    ULONG signature;
    ULONG version;
    void *routines[17];
};

__declspec(dllimport) struct hal_dispatch_table HalDispatchTable;
__declspec(dllimport) struct hal_private_dispatch_table HalPrivateDispatchTable;
__declspec(dllimport) UCHAR HalConvertDeviceIdtToIrql(ULONG device_idt_vector);
__declspec(dllimport) NTSTATUS ZwPowerInformation(
    ULONG information_level, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length);
__declspec(dllimport) void IoInitializeRemoveLockEx(
    void *lock, ULONG tag, ULONG minutes, ULONG watermark, ULONG size);
__declspec(dllimport) void IoReleaseRemoveLockAndWaitEx(
    void *lock, void *tag, ULONG size);
__declspec(dllimport) NTSTATUS ZwClose(uint64_t handle);
__declspec(dllimport) void ObDereferenceObject(void *object);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(
    uint64_t handle, ULONG desired_access, void *object_type,
    UCHAR access_mode, void **object, void *handle_information);
__declspec(dllimport) NTSTATUS IoReportDetectedDevice(
    void *driver, ULONG bus_type, ULONG bus_number, ULONG slot,
    void *resources, void *requirements, UCHAR assigned, void **device);
__declspec(dllimport) void IoDeleteDevice(void *device);
__declspec(dllimport) void *KeInitializeEvent(void *event, UCHAR type,
                                               UCHAR state);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *event, ULONG wait_reason, UCHAR wait_mode, UCHAR alertable,
    const int64_t *timeout);
struct whea_error_source_configuration {
    ULONG source_type;
    ULONG reserved;
    void *callbacks[5];
};
_Static_assert(offsetof(struct whea_error_source_configuration, callbacks) == 8,
               "WHEA callback layout");
_Static_assert(sizeof(struct whea_error_source_configuration) == 0x30,
               "WHEA descriptor size");
__declspec(dllimport) NTSTATUS WheaConfigureErrorSource(
    ULONG source_index,
    const struct whea_error_source_configuration *configuration);
__declspec(dllimport) NTSTATUS WheaUnconfigureErrorSource(ULONG source_index);
__declspec(dllimport) NTSTATUS EmClientQueryRuleState(
    const UCHAR rule_id[16], ULONG *state);

static ULONG whea_fixture_callback(void)
{
    return 0;
}

static void power_registration_callback(void)
{
}

typedef NTSTATUS (__attribute__((ms_abi)) *power_dispatch_fn)(const void *);

static ULONG power_notification_calls;
static ULONG power_notification_payload;

static UCHAR power_notification_callback(ULONG notification, void *payload)
{
    ++power_notification_calls;
    return notification == 5 && payload == &power_notification_payload;
}

static NTSTATUS power_notification_test(power_dispatch_fn dispatch)
{
    /* Synthetic target storage tests the pointer chain independently of ACPI
     * and of a complete PoFx plugin/device registration implementation. */
    _Alignas(8) UCHAR power_device[0x4b8] = {};
    _Alignas(8) UCHAR plugin[0x78] = {};
    struct {
        ULONG type;
        ULONG reserved;
        ULONGLONG reserved8;
        ULONG notification;
        ULONG reserved14;
        void *device;
        void *payload;
        ULONGLONG payload_length;
        UCHAR handled;
        UCHAR tail[7];
    } request = {
        .notification = 5,
        .device = power_device,
        .payload = &power_notification_payload,
        .payload_length = sizeof(power_notification_payload),
        .handled = 0xa5,
    };
    _Static_assert(offsetof(__typeof__(request), handled) == 0x30,
                   "power notification result offset");
    *(void **)(power_device + 0x50) = plugin;
    *(void **)(plugin + 0x70) = (void *)power_notification_callback;
    *(ULONG *)(power_device + 0x338) = 4;
    IoInitializeRemoveLockEx(power_device + 0x110, 0x4d584650, 0, 0, 0x20);
    if (dispatch(&request) || request.handled != 1 ||
        power_notification_calls != 1 ||
        *(ULONG *)(power_device + 0x114) != 1)
        return (NTSTATUS)0xc0020210;

    *(ULONG *)(power_device + 0x338) = 0;
    request.handled = 0xa5;
    if (dispatch(&request) != (NTSTATUS)0xc0000001 ||
        request.handled != 0 || power_notification_calls != 1)
        return (NTSTATUS)0xc0020211;
    *(ULONG *)(power_device + 0x338) = 4;
    IoReleaseRemoveLockAndWaitEx(power_device + 0x110, &request, 0x20);
    request.handled = 0xa5;
    if (dispatch(&request) != (NTSTATUS)0xc0000056 ||
        request.handled != 0 || power_notification_calls != 1 ||
        *(ULONG *)(power_device + 0x114) != 0)
        return (NTSTATUS)0xc0020212;
    return 0;
}

static NTSTATUS whea_lifecycle_test(void)
{
    struct whea_error_source_configuration configuration = {
        .source_type = 4,
    };

    if (WheaConfigureErrorSource(17, (void *)(uintptr_t)1) !=
            (NTSTATUS)0xc000000d ||
        WheaUnconfigureErrorSource(17) != (NTSTATUS)0xc000000d ||
        WheaUnconfigureErrorSource(0) != (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020200;
    if (WheaConfigureErrorSource(0, &configuration) !=
            (NTSTATUS)0xc0000001 ||
        WheaConfigureErrorSource(0, (void *)(uintptr_t)1) !=
            (NTSTATUS)0xc0000001 ||
        WheaUnconfigureErrorSource(0) != (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020201;

    for (ULONG index = 0; index < 4; ++index)
        configuration.callbacks[index] = (void *)whea_fixture_callback;
    configuration.callbacks[4] = (void *)(uintptr_t)1;
    if (WheaConfigureErrorSource(0, &configuration) !=
        (NTSTATUS)0xc000007a)
        return (NTSTATUS)0xc0020202;

    configuration.callbacks[4] = (void *)whea_fixture_callback;
    if (WheaConfigureErrorSource(0, &configuration) !=
            (NTSTATUS)0xc0000001 ||
        WheaConfigureErrorSource(0, (void *)(uintptr_t)1) !=
            (NTSTATUS)0xc0000001 ||
        WheaUnconfigureErrorSource(0) != (NTSTATUS)0xc0000001 ||
        WheaConfigureErrorSource(0, &configuration) !=
            (NTSTATUS)0xc0000001 ||
        WheaUnconfigureErrorSource(0) != (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020203;
    return 0;
}

typedef ULONG (__attribute__((ms_abi)) *hal_init_pnp_fn)(
    const struct hal_acpi_interface *interface,
    struct hal_acpi_dispatch **dispatch_out);
typedef ULONG (__attribute__((ms_abi)) *hal_interrupt_query_fn)(
    ULONG gsi, ULONG descriptor_length, const void *resource, void *context);
typedef NTSTATUS (__attribute__((ms_abi)) *hal_private_sync_volumes_fn)(
    void *arg1, void *arg2, void *arg3, void *arg4, void *arg5, ULONG arg6);
typedef void (__attribute__((ms_abi)) *hal_private_initialize_oplock_fn)(
    void *arg1, void *arg2, void *arg3, void *arg4, void *arg5, ULONG arg6);

static NTSTATUS hal_private_dispatch_test(void)
{
    hal_private_sync_volumes_fn sync_volumes =
        (hal_private_sync_volumes_fn)HalPrivateDispatchTable.routines[63];
    hal_private_initialize_oplock_fn initialize_oplock =
        (hal_private_initialize_oplock_fn)HalPrivateDispatchTable.routines[64];

    if (HalPrivateDispatchTable.version != 0x33 ||
        !sync_volumes || !initialize_oplock)
        return (NTSTATUS)0xc0020310;
    if (sync_volumes(0, 0, 0, 0, (void *)(uintptr_t)0x1234, 1) != 0)
        return (NTSTATUS)0xc0020311;
    initialize_oplock(0, 0, 0, 0, (void *)(uintptr_t)0x5678, 1);
    return 0;
}

static NTSTATUS hal_gsi_range_test(void)
{
    struct hal_acpi_interface interface = {
        .signature = 0x41435049,
        .version = 2,
    };
    struct hal_acpi_dispatch *dispatch = 0;
    hal_init_pnp_fn initialize = (hal_init_pnp_fn)HalDispatchTable.routines[12];
    hal_interrupt_query_fn query;

    if (!initialize || initialize(&interface, &dispatch) || !dispatch ||
        dispatch->signature != 0x204c4148 || dispatch->version != 4 ||
        !dispatch->routines[7])
        return (NTSTATUS)0xc0020300;
    query = (hal_interrupt_query_fn)dispatch->routines[7];
    if (query(0, 0x0c, 0, 0) != 0x18170011U ||
        query(23, 0x0c, 0, 0) != 0x18170011U)
        return (NTSTATUS)0xc0020301;
    if (query(24, 0x0c, 0, 0) != 0xf0000000U ||
        query(0xffffffffU, 0x0c, 0, 0) != 0xf0000000U)
        return (NTSTATUS)0xc0020302;
    return 0;
}

typedef NTSTATUS (__attribute__((ms_abi)) *hal_query_fn)(
    ULONG information_class, ULONG buffer_size, void *buffer,
    ULONG *return_length);

struct ttm_test_list_entry {
    struct ttm_test_list_entry *flink;
    struct ttm_test_list_entry *blink;
};

struct ttm_test_device {
    struct ttm_test_list_entry link;
    void *pnp_node;
    ULONG device_id;
    ULONG category;
    int32_t terminal_id;
    ULONG device_type;
    ULONG flags;
};

static volatile struct ttm_test_device *find_ttm_device(void *terminal_body,
                                                        ULONG device_id)
{
    UCHAR *session = *(void **)((UCHAR *)terminal_body + 0x10);
    struct ttm_test_list_entry *head =
        (struct ttm_test_list_entry *)(session + 0x58);

    for (struct ttm_test_list_entry *entry = head->flink;
         entry != head; entry = entry->flink) {
        struct ttm_test_device *device =
            (struct ttm_test_device *)entry;
        if (device->device_id == device_id)
            return device;
    }
    return (void *)0;
}

static void DriverUnload(void *driver_object)
{
    (void)driver_object;
}

static void (*volatile driver_unload_callback)(void *) = DriverUnload;

static NTSTATUS hal_convert_device_idt_to_irql_test(void)
{
    static const struct {
        ULONG vector;
        UCHAR expected_irql;
    } cases[] = {
        {0x00, 3}, {0x2f, 3}, {0x30, 3}, {0x3f, 3},
        {0x40, 4}, {0xbf, 11}, {0xc0, 12}, {0xcf, 12},
        {0xd0, 12}, {0xff, 12}, {0x100, 3}, {0xffffffff, 3},
    };

    for (ULONG index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index)
        if (HalConvertDeviceIdtToIrql(cases[index].vector) !=
            cases[index].expected_irql)
            return (NTSTATUS)(0xc0020300 + index);
    return 0;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
#ifdef WHISKY_POWER_SHORT_OUTPUT_TEST
    struct {
        ULONG type;
        ULONG version;
        void *callback;
        void *context;
        void *object;
    } request = {
        .version = 1,
        .callback = (void *)power_registration_callback,
        .object = driver_object,
    };
    ULONGLONG output[2] = {
        0x1122334455667788ULL, 0x8877665544332211ULL,
    };
    if (ZwPowerInformation(0x57, &request, sizeof(request) - 1,
                           output, sizeof(output)) != (NTSTATUS)0xc0000023)
        return (NTSTATUS)0xc0020220;
    if (ZwPowerInformation(0x57, &request, sizeof(request), output, 0) !=
            (NTSTATUS)0xc0000023)
        return (NTSTATUS)0xc0020221;
    request.version = 2;
    if (ZwPowerInformation(0x57, &request, sizeof(request), output, 8) !=
            (NTSTATUS)0xc0000059)
        return (NTSTATUS)0xc0020222;
    request.version = 1;
    if (ZwPowerInformation(0x57, &request, sizeof(request), output, 8) !=
            (NTSTATUS)0xc0000023 ||
        output[0] != 0x1122334455667788ULL ||
        output[1] != 0x8877665544332211ULL)
        return (NTSTATUS)0xc0020223;
    /* Registration precedes the final output copy and survives its failure. */
    if (ZwPowerInformation(0x57, &request, sizeof(request),
                           output, sizeof(output)) != (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020224;
    *(void **)((UCHAR *)driver_object + 0x68) = driver_unload_callback;
    return 0;
#endif
    hal_query_fn query = (hal_query_fn)HalDispatchTable.routines[0];
    UCHAR secondary_information[56];
    ULONG return_length;
    ULONG processor_mode;
    ULONGLONG maximum_physical_address;
    NTSTATUS status;

    (void)registry_path;
    if (HalDispatchTable.version != 4 || !query)
        return (NTSTATUS)0xc0020101;
#ifdef WHISKY_HAL_PREINIT_TEST
    /* The initial table entry returns without touching any argument. */
    return_length = 0x55667788;
    processor_mode = 0x12345678;
    status = query(0x11, sizeof(processor_mode), &processor_mode, &return_length);
    if (status != (NTSTATUS)0xc0000148 || return_length != 0x55667788 ||
        processor_mode != 0x12345678 ||
        query(0x7fffffff, 0, NULL, NULL) != (NTSTATUS)0xc0000148)
        return (NTSTATUS)0xc0020157;
    status = hal_private_dispatch_test();
    if (status)
        return status;
    *(void **)((UCHAR *)driver_object + 0x68) = driver_unload_callback;
    return 0;
#endif
    status = hal_convert_device_idt_to_irql_test();
    if (status)
        return status;
    status = hal_private_dispatch_test();
    if (status)
        return status;
    status = whea_lifecycle_test();
    if (status)
        return status;
    status = hal_gsi_range_test();
    if (status)
        return status;

    static const UCHAR acpi_disable_s1_rule[16] = {
        0x3c, 0x17, 0x69, 0xff, 0x34, 0x28, 0x0c, 0x4e,
        0xb7, 0x6b, 0xd6, 0xe8, 0xd4, 0xd0, 0x89, 0x76,
    };
    ULONG rule_state = UINT32_MAX;
    status = EmClientQueryRuleState(acpi_disable_s1_rule, &rule_state);
    if (status == (NTSTATUS)0xc0000006) {
        if (rule_state != 1)
            return (NTSTATUS)0xc0020204;
    } else if (status == 0) {
        ULONG repeated_state = UINT32_MAX;

        if (rule_state > 2 ||
            EmClientQueryRuleState(acpi_disable_s1_rule, &repeated_state) ||
            repeated_state != rule_state)
            return (NTSTATUS)0xc0020205;
    } else {
        return (NTSTATUS)0xc0020206;
    }

    processor_mode = UINT32_MAX;
    return_length = UINT32_MAX;
    status = query(0x09, sizeof(processor_mode), &processor_mode,
                   &return_length);
    if (status || processor_mode != 2 || return_length != sizeof(processor_mode))
        return (NTSTATUS)0xc0020102;

    processor_mode = UINT32_MAX;
    return_length = UINT32_MAX;
    status = query(0x09, 0, &processor_mode, &return_length);
    if (status || return_length || processor_mode != UINT32_MAX)
        return (NTSTATUS)0xc0020103;

    processor_mode = UINT32_MAX;
    return_length = UINT32_MAX;
    status = query(0x09, 2, &processor_mode, &return_length);
    if (status || return_length != 2)
        return (NTSTATUS)0xc0020115;
    if (processor_mode != 0xffff0002U)
        return (NTSTATUS)0xc0020116;

    maximum_physical_address = 0;
    return_length = UINT32_MAX;
    status = query(0x11, sizeof(maximum_physical_address),
                   &maximum_physical_address, &return_length);
    if (status || !maximum_physical_address || return_length != 8)
        return (NTSTATUS)0xc0020104;
    return_length = UINT32_MAX;
    status = query(0x11, 7, &maximum_physical_address, &return_length);
    if (status != (NTSTATUS)0xc0000004 || return_length)
        return (NTSTATUS)0xc002010e;

    UCHAR short_boot_state[64];
    for (ULONG index = 0; index < sizeof(short_boot_state); ++index)
        short_boot_state[index] = 0xa5;
    return_length = UINT32_MAX;
    status = query(0x0b, sizeof(short_boot_state) - 1,
                   short_boot_state, &return_length);
    if (status != (NTSTATUS)0xc0000004 || return_length)
        return (NTSTATUS)0xc002010f;
    for (ULONG index = 0; index < sizeof(short_boot_state); ++index)
        if (short_boot_state[index] != 0xa5)
            return (NTSTATUS)0xc0020110;
    status = query(0x0b, sizeof(short_boot_state),
                   short_boot_state, &return_length);
    if (status != (NTSTATUS)0xc0000148 || return_length)
        return (NTSTATUS)0xc0020111;

    for (ULONG index = 0; index < sizeof(secondary_information); ++index)
        secondary_information[index] = 0xa5;
    return_length = UINT32_MAX;
    status = query(0x1c, sizeof(secondary_information) - 1,
                   secondary_information, &return_length);
    if (status != (NTSTATUS)0xc0000004 || return_length)
        return (NTSTATUS)0xc0020105;
    for (ULONG index = 0; index < sizeof(secondary_information); ++index)
        if (secondary_information[index] != 0xa5)
            return (NTSTATUS)0xc0020106;

    return_length = UINT32_MAX;
    status = query(0x1c, sizeof(secondary_information),
                   secondary_information, &return_length);
    if (status != (NTSTATUS)0xc0000001 || return_length != 56)
        return (NTSTATUS)0xc0020107;
    for (ULONG index = 0; index < sizeof(secondary_information); ++index)
        if (secondary_information[index])
            return (NTSTATUS)0xc0020108;

    return_length = UINT32_MAX;
    status = query(0x1d, 0x17, secondary_information, &return_length);
    if (status != (NTSTATUS)0xc0000004 || return_length)
        return (NTSTATUS)0xc0020109;
    status = query(0x1d, 0x18, secondary_information, &return_length);
    if (status != (NTSTATUS)0xc0000002 || return_length)
        return (NTSTATUS)0xc002010a;

    status = query(0x08, 0, (void *)0, &return_length);
    if (status != (NTSTATUS)0xc0000148 || return_length)
        return (NTSTATUS)0xc002010b;
    status = query(0x7fffffff, 0, (void *)0, &return_length);
    if (status != (NTSTATUS)0xc0000148 || return_length)
        return (NTSTATUS)0xc002010c;

    struct {
        ULONGLONG buffer;
        ULONGLONG length;
        ULONGLONG offset;
        ULONG slot;
        ULONG flags;
    } power_memory = {
        .buffer = (ULONGLONG)(uintptr_t)secondary_information,
        .length = sizeof(secondary_information),
        .slot = 3,
    };
    for (ULONG index = 0; index < sizeof(secondary_information); ++index)
        secondary_information[index] = (UCHAR)(0x40 + index);
    status = ZwPowerInformation(0x5e, &power_memory, sizeof(power_memory),
                                (void *)0, 0);
    if (status)
        return (NTSTATUS)0xc0020112;
    power_memory.length = 4;
    power_memory.offset = 8;
    power_memory.flags = 1;
    status = ZwPowerInformation(0x5e, &power_memory, sizeof(power_memory),
                                (void *)0, 0);
    if (status)
        return (NTSTATUS)0xc0020113;
    if (ZwPowerInformation(0x5e, &power_memory,
                           sizeof(power_memory) - 1, (void *)0, 0) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020114;

    struct {
        ULONG internal_type;
        ULONG version;
    } internal_power_query = { 0x3f, 0 };
    ULONGLONG helper_block = 0;
    if (ZwPowerInformation(0x57, &internal_power_query,
                           sizeof(internal_power_query), (void *)0, 0) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020117;
    if (ZwPowerInformation(0x57, &internal_power_query,
                           sizeof(internal_power_query), &helper_block, 4) !=
        (NTSTATUS)0xc0000023)
        return (NTSTATUS)0xc0020118;
    status = ZwPowerInformation(0x57, &internal_power_query,
                                sizeof(internal_power_query), &helper_block,
                                sizeof(helper_block));
    if (status || !helper_block)
        return (NTSTATUS)0xc0020119;
    internal_power_query.version = 0xffffffff;
    status = ZwPowerInformation(0x57, &internal_power_query,
                                sizeof(internal_power_query), &helper_block,
                                sizeof(helper_block));
    if (status || !helper_block)
        return (NTSTATUS)0xc0020214;
    internal_power_query.internal_type = 0x1000;
    status = ZwPowerInformation(0x57, &internal_power_query,
                                sizeof(internal_power_query), &helper_block,
                                sizeof(helper_block));
    if (status != (NTSTATUS)0xc0000023)
        return (NTSTATUS)0xc002011a;
    internal_power_query.internal_type = 0x1000;
    status = ZwPowerInformation(0x57, &internal_power_query,
                                sizeof(internal_power_query),
                                &helper_block, 8);
    if (status != (NTSTATUS)0xc0000023)
        return (NTSTATUS)0xc002011b;

    struct {
        ULONG type;
        ULONG version;
        void *callback;
        void *context;
        void *object;
    } power_callback_request = {
        .callback = (void *)power_registration_callback,
        .object = driver_object,
    };
    ULONGLONG power_callback_output[2] = {
        0x1122334455667788ULL, 0x8877665544332211ULL,
    };
    power_callback_request.version = 2;
    if (ZwPowerInformation(0x57, &power_callback_request,
                           sizeof(power_callback_request),
                           power_callback_output,
                           sizeof(power_callback_output)) !=
            (NTSTATUS)0xc0000059 ||
        power_callback_output[0] != 0x1122334455667788ULL ||
        power_callback_output[1] != 0x8877665544332211ULL)
        return (NTSTATUS)0xc002012e;
    power_callback_request.version = 1;
    power_callback_request.callback = NULL;
    if (ZwPowerInformation(0x57, &power_callback_request,
                           sizeof(power_callback_request),
                           power_callback_output,
                           sizeof(power_callback_output)) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020130;
    power_callback_request.callback = (void *)power_registration_callback;
    power_callback_request.type = 0x44;
    if (ZwPowerInformation(0x57, &power_callback_request,
                           sizeof(power_callback_request),
                           power_callback_output,
                           sizeof(power_callback_output)) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020213;
    power_callback_request.type = 0;
    if (ZwPowerInformation(0x57, &power_callback_request,
                           sizeof(power_callback_request),
                           power_callback_output,
                           sizeof(power_callback_output)) ||
        !power_callback_output[0] || power_callback_output[1])
        return (NTSTATUS)0xc002012f;
    if (ZwPowerInformation(0x57, &power_callback_request,
                           sizeof(power_callback_request),
                           power_callback_output,
                           sizeof(ULONGLONG)) !=
            (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020131;
    power_dispatch_fn power_dispatch =
        (power_dispatch_fn)(uintptr_t)power_callback_output[0];
    struct {
        ULONG type;
        ULONG reserved;
        ULONGLONG reserved8;
        ULONG version;
        UCHAR feature;
        UCHAR padding[3];
    } power_feature_query = { .type = 2, .version = 0 };
    _Static_assert(__builtin_offsetof(__typeof__(power_feature_query), version) ==
                   0x10, "power feature query version offset");
    _Static_assert(__builtin_offsetof(__typeof__(power_feature_query), feature) ==
                   0x14, "power feature query result offset");
    if (!power_dispatch || power_dispatch(&power_feature_query) !=
            (NTSTATUS)0xc00000bb)
        return (NTSTATUS)0xc0020133;
    power_feature_query.version = 1;
    if (power_dispatch(&power_feature_query) || power_feature_query.feature != 0)
        return (NTSTATUS)0xc0020134;
    status = power_notification_test(power_dispatch);
    if (status)
        return status;

    power_callback_output[0] = 0x1122334455667788ULL;
    power_callback_output[1] = 0x8877665544332211ULL;
    if (ZwPowerInformation(0x57, &power_callback_request,
                           sizeof(power_callback_request),
                           power_callback_output,
                           sizeof(power_callback_output)) !=
            (NTSTATUS)0xc0000001 ||
        power_callback_output[0] != 0x1122334455667788ULL ||
        power_callback_output[1] != 0x8877665544332211ULL)
        return (NTSTATUS)0xc0020135;

    struct {
        ULONG type;
        ULONG version;
        ULONGLONG value;
        ULONG state;
        ULONG flags;
        UCHAR payload[0x220];
    } ttm = {};
    struct {
        ULONGLONG object_body;
        ULONG terminal_id;
        ULONG reserved;
    } create_terminal_output = {};
    ULONGLONG terminal_handle = 0;
    ULONGLONG event_queue_handle = 0;
    ULONGLONG observer = 0;
    void *late_pdo = NULL;
    void *terminal_body = (void *)0;
    void *default_terminal_body = (void *)0;
    void *pnp_device = (void *)0;
#define TTM_TEST_FAILURE(code) do { \
        if (late_pdo) IoDeleteDevice(late_pdo); \
        if (observer) ZwClose(observer); \
        if (pnp_device) IoDeleteDevice(pnp_device); \
        if (event_queue_handle) ZwClose(event_queue_handle); \
        if (terminal_handle) ZwClose(terminal_handle); \
        if (terminal_body) ObDereferenceObject(terminal_body); \
        if (default_terminal_body) ObDereferenceObject(default_terminal_body); \
        return (NTSTATUS)(code); \
    } while (0)
    ttm.type = 0x1000;
    ttm.value = 0x1f0003;
    status = ZwPowerInformation(0x57, &ttm, 0x0c, &terminal_handle, 8);
    if (status || !terminal_handle)
        TTM_TEST_FAILURE(0xc002011c);

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1001;
    ttm.value = 0x1f0003;
    *(ULONGLONG *)((UCHAR *)&ttm + 0x10) = terminal_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x18,
                                &create_terminal_output,
                                sizeof(create_terminal_output));
    if (status || !create_terminal_output.object_body ||
        create_terminal_output.terminal_id != 1)
        TTM_TEST_FAILURE(0xc002011d);
    terminal_body = (void *)(uintptr_t)create_terminal_output.object_body;
    status = IoReportDetectedDevice(driver_object, 0, 0, 0x31,
                                    (void *)0, (void *)0, 0, &pnp_device);
    if (status || !pnp_device)
        TTM_TEST_FAILURE(0xc002012d);

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1003;
    ttm.value = terminal_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10,
                                (void *)(uintptr_t)0xdeadbeef, 8);
    if (status != (NTSTATUS)0xc0000005)
        TTM_TEST_FAILURE(0xc0020153);

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1003;
    ttm.value = terminal_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, &event_queue_handle, 8);
    if (status || !event_queue_handle)
        TTM_TEST_FAILURE(0xc002011e);

    /* TtmiPublishDeviceEnumerationEvents walks the complete device list.
     * A phase-7 guest already has platform PDOs. Match our retained PDO
     * and check the complete ordered stream against the session list. */
    ULONG device_id = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
        ULONG match = 0;
        if (pass) {
            memset(&ttm, 0, sizeof(ttm));
            ttm.type = 0x1003;
            ttm.value = terminal_handle;
            if (ZwPowerInformation(0x57, &ttm, 0x10, &observer, 8) ||
                !observer || observer == event_queue_handle)
                TTM_TEST_FAILURE(0xc0020158);
        }
        UCHAR *session = *(void **)((UCHAR *)terminal_body + 0x10);
        struct ttm_test_list_entry *head =
            (struct ttm_test_list_entry *)(session + 0x58);
        for (struct ttm_test_list_entry *link = head->flink; link != head;
             link = link->flink) {
            struct ttm_test_device *expected = (struct ttm_test_device *)link;

            memset(&ttm, 0, sizeof(ttm));
            ttm.type = 0x1004;
            ttm.value = pass ? observer : event_queue_handle;
            status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                        sizeof(ttm.payload));
            if (status || *(ULONG *)ttm.payload != 0 || !expected->device_id ||
                *(ULONG *)(ttm.payload + 8) != expected->device_id ||
                *(int32_t *)(ttm.payload + 12) != expected->terminal_id ||
                *(ULONG *)(ttm.payload + 16) != expected->category ||
                *(ULONG *)(ttm.payload + 20) != expected->device_type ||
                !expected->pnp_node)
                TTM_TEST_FAILURE(0xc002011f);
            if (*(void **)((UCHAR *)expected->pnp_node + 0x20) == pnp_device) {
                if (match || expected->terminal_id != -1 ||
                    !*(USHORT *)(ttm.payload + 0x18))
                    TTM_TEST_FAILURE(0xc0020155);
                match = expected->device_id;
            }
        }
        if (!match || (pass && match != device_id))
            TTM_TEST_FAILURE(0xc0020156);
        device_id = match;
        memset(&ttm, 0, sizeof(ttm));
        ttm.type = 0x1004;
        ttm.value = pass ? observer : event_queue_handle;
        status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                    sizeof(ttm.payload));
        if (status || *(ULONG *)ttm.payload != 1 ||
            *(ULONG *)(ttm.payload + 8) != 0)
            TTM_TEST_FAILURE(0xc0020140);

        memset(ttm.payload, 0xa5, sizeof(ttm.payload));
        status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                    sizeof(ttm.payload));
        if (status != (NTSTATUS)0x8000001a)
            TTM_TEST_FAILURE(0xc0020128);
        for (ULONG index = 0; index < sizeof(ttm.payload); ++index)
            if (ttm.payload[index] != 0xa5)
                TTM_TEST_FAILURE(0xc0020127);

    }

    /* A freshly reported PDO is announced to both existing queues.
     * Wait for worker publication before deletion. */
    if (IoReportDetectedDevice(driver_object, 0, 0, 0x32, NULL, NULL,
                               0, &late_pdo) || !late_pdo)
        TTM_TEST_FAILURE(0xc0020159);
    ULONG late_id = 0;
    UCHAR pause[0x80] = {};
    KeInitializeEvent(pause, 0, 0);
    const int64_t interval = -100000;
    for (unsigned phase = 0; phase < 2; ++phase) {
        if (phase) {
            IoDeleteDevice(late_pdo);
            late_pdo = NULL;
        }
        for (unsigned pass = 0; pass < 2; ++pass) {
            memset(&ttm, 0, sizeof(ttm));
            ttm.type = 0x1004;
            ttm.value = pass ? observer : event_queue_handle;
            for (unsigned retry = 0; retry < 100; ++retry) {
                status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                            sizeof(ttm.payload));
                if (status != (NTSTATUS)0x8000001a)
                    break;
                KeWaitForSingleObject(pause, 0, 0, 0, &interval);
            }
            if (status || *(ULONG *)ttm.payload != (phase ? 5U : 3U))
                TTM_TEST_FAILURE(0xc002015a);
            ULONG id = *(ULONG *)(ttm.payload + 8);
            if (!phase && !pass)
                late_id = id;
            if (!id || id == device_id || id != late_id)
                TTM_TEST_FAILURE(0xc002015b);
            if (phase) {
                for (unsigned i = 12; i < sizeof(ttm.payload); ++i)
                    if (ttm.payload[i])
                        TTM_TEST_FAILURE(0xc002015c);
            } else if (*(int32_t *)(ttm.payload + 12) != -1 ||
                       !*(USHORT *)(ttm.payload + 24)) {
                TTM_TEST_FAILURE(0xc002015d);
            }
        }
    }
    if (ZwClose(observer))
        TTM_TEST_FAILURE(0xc002015e);
    observer = 0;

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x100a;
    ttm.value = 0xdeadbeef;
    ttm.state = device_id;
    ttm.flags = 1;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0) !=
        (NTSTATUS)0xc0000008)
        TTM_TEST_FAILURE(0xc0020148);

    ttm.value = terminal_handle;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0) !=
        (NTSTATUS)0xc000000d)
        TTM_TEST_FAILURE(0xc0020149);

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1006;
    ttm.value = terminal_handle;
    ttm.state = device_id;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc002012e);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1004;
    ttm.value = event_queue_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                sizeof(ttm.payload));
    if (status || *(ULONG *)ttm.payload != 4 ||
        *(ULONG *)(ttm.payload + 8) != device_id ||
        *(int32_t *)(ttm.payload + 0x0c) != 0)
        TTM_TEST_FAILURE(0xc002012f);
    for (ULONG i = 16; i < sizeof(ttm.payload); ++i)
        if (ttm.payload[i])
            TTM_TEST_FAILURE(0xc002015f);

    volatile struct ttm_test_device *ttm_device =
        find_ttm_device(terminal_body, device_id);
    if (!ttm_device)
        TTM_TEST_FAILURE(0xc002014c);
    int32_t assigned_terminal_id = ttm_device->terminal_id;
    ttm_device->terminal_id = assigned_terminal_id + 1;
    UCHAR worker_wait_event[0x80] = {};
    KeInitializeEvent(worker_wait_event, 0, 0);
    const int64_t worker_wait_timeout = -100000;

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x100a;
    ttm.value = terminal_handle;
    ttm.state = device_id;
    ttm.flags = 1;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0) !=
        (NTSTATUS)0xc000000d)
        TTM_TEST_FAILURE(0xc0020149);
    ttm_device->terminal_id = assigned_terminal_id;

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x100a;
    ttm.value = terminal_handle;
    ttm.state = device_id;
    ttm.flags = 0;
    ttm_device->flags &= ~0x40U;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0))
        TTM_TEST_FAILURE(0xc0020142);
    for (ULONG retry = 0; retry < 100 &&
         (ttm_device->flags & 0x40U); ++retry)
        KeWaitForSingleObject(worker_wait_event, 0, 0, 0,
                              &worker_wait_timeout);
    if ((ttm_device->flags & 0x40U) || (ttm_device->flags & 0x80U))
        TTM_TEST_FAILURE(0xc0020151);

    ttm.flags = 1;
    ttm_device->flags &= ~0x40U;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0))
        TTM_TEST_FAILURE(0xc0020143);
    for (ULONG retry = 0; retry < 100 &&
         (ttm_device->flags & 0x40U); ++retry)
        KeWaitForSingleObject(worker_wait_event, 0, 0, 0,
                              &worker_wait_timeout);
    if ((ttm_device->flags & 0x40U) || !(ttm_device->flags & 0x80U))
        TTM_TEST_FAILURE(0xc002014d);

    ttm.flags = 2;
    ttm_device->flags &= ~0x40U;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0))
        TTM_TEST_FAILURE(0xc0020144);
    for (ULONG retry = 0; retry < 100 &&
         (ttm_device->flags & 0x40U); ++retry)
        KeWaitForSingleObject(worker_wait_event, 0, 0, 0,
                              &worker_wait_timeout);
    if ((ttm_device->flags & 0x40U) || (ttm_device->flags & 0x80U))
        TTM_TEST_FAILURE(0xc002014e);

    ttm.state = device_id + 0x10000;
    if (ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0) !=
        (NTSTATUS)0xc0000225)
        TTM_TEST_FAILURE(0xc0020145);

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x100a;
    ttm.value = terminal_handle;
    ttm.state = device_id;
    ttm.flags = 1;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020146);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1002;
    ttm.value = terminal_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020130);
    for (ULONG retry = 0; retry < 100 &&
         (ttm_device->flags & 0x10U); ++retry)
        KeWaitForSingleObject(worker_wait_event, 0, 0, 0,
                              &worker_wait_timeout);
    if (ttm_device->flags & 0x10U)
        TTM_TEST_FAILURE(0xc0020154);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1004;
    ttm.value = event_queue_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                sizeof(ttm.payload));
    if (status || *(ULONG *)ttm.payload != 4 ||
        *(ULONG *)(ttm.payload + 8) != device_id ||
        *(int32_t *)(ttm.payload + 0x0c) != -1)
        TTM_TEST_FAILURE(0xc0020131);

    IoDeleteDevice(pnp_device);
    pnp_device = (void *)0;
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1004;
    ttm.value = event_queue_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                sizeof(ttm.payload));
    if (status || *(ULONG *)ttm.payload != 5 ||
        *(ULONG *)(ttm.payload + 8) != device_id)
        TTM_TEST_FAILURE(0xc0020141);

    memset(ttm.payload, 0xa5, sizeof(ttm.payload));
    status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                sizeof(ttm.payload));
    if (status != (NTSTATUS)0x8000001a)
        TTM_TEST_FAILURE(0xc0020128);
    for (ULONG index = 0; index < sizeof(ttm.payload); ++index)
        if (ttm.payload[index] != 0xa5)
            TTM_TEST_FAILURE(0xc0020127);

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1002;
    ttm.value = terminal_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020120);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1005;
    ttm.value = terminal_handle;
    ttm.state = 1;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020121);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1007;
    ttm.value = terminal_handle;
    ttm.state = 1;
    ttm.flags = 8;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020123);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1008;
    ttm.value = terminal_handle;
    ttm.state = 10;
    ttm.flags = 20;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020124);

    /* Exercise the target's state-driven power transition independently of
     * the request action. The returned terminal body is a referenced native
     * object, so initialize its target lifecycle field before dispatch. */
    status = ObReferenceObjectByHandle(terminal_handle, 2, (void *)0, 0,
                                       &default_terminal_body, (void *)0);
    if (status || !default_terminal_body)
        TTM_TEST_FAILURE(0xc002012c);
    *(ULONG *)((UCHAR *)default_terminal_body + 0x28) = 2;
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1009;
    ttm.value = terminal_handle;
    ttm.state = 0x1234;
    ttm.flags = 1;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc0020129);
    if (*(ULONG *)((UCHAR *)default_terminal_body + 0x38) != 8)
        TTM_TEST_FAILURE(0xc002012b);
    ttm.flags = 0;
    status = ZwPowerInformation(0x57, &ttm, 0x18, (void *)0, 0);
    if (status)
        TTM_TEST_FAILURE(0xc002012a);
    ObDereferenceObject(terminal_body);
    terminal_body = (void *)0;
    ObDereferenceObject(default_terminal_body);
    default_terminal_body = (void *)0;

    if (ZwClose(event_queue_handle) || ZwClose(terminal_handle))
        TTM_TEST_FAILURE(0xc0020126);
    event_queue_handle = 0;
    terminal_handle = 0;
#undef TTM_TEST_FAILURE

    *(void **)((UCHAR *)driver_object + 0x68) = driver_unload_callback;
    return 0;
}
