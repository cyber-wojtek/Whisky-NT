#include <stdint.h>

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

__declspec(dllimport) struct hal_dispatch_table HalDispatchTable;
__declspec(dllimport) NTSTATUS ZwPowerInformation(
    ULONG information_level, const void *input_buffer,
    ULONG input_buffer_length, void *output_buffer,
    ULONG output_buffer_length);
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

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    hal_query_fn query = (hal_query_fn)HalDispatchTable.routines[0];
    UCHAR secondary_information[56];
    ULONG return_length;
    ULONG processor_mode;
    ULONGLONG maximum_physical_address;
    NTSTATUS status;

    (void)registry_path;
    if (HalDispatchTable.version != 4 || !query)
        return (NTSTATUS)0xc0020101;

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
    void *terminal_body = (void *)0;
    void *default_terminal_body = (void *)0;
    void *pnp_device = (void *)0;
#define TTM_TEST_FAILURE(code) do { \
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

    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1004;
    ttm.value = event_queue_handle;
    status = ZwPowerInformation(0x57, &ttm, 0x10, ttm.payload,
                                sizeof(ttm.payload));
    if (status || *(ULONG *)ttm.payload != 0 ||
        *(ULONG *)(ttm.payload + 8) == 0 ||
        *(int32_t *)(ttm.payload + 0x0c) != -1 ||
        *(USHORT *)(ttm.payload + 0x18) == 0)
        TTM_TEST_FAILURE(0xc002011f);
    ULONG device_id = *(ULONG *)(ttm.payload + 8);
    memset(&ttm, 0, sizeof(ttm));
    ttm.type = 0x1004;
    ttm.value = event_queue_handle;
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
