#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uintptr_t SIZE_T;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xc0000023U)

struct alpc_message_attributes {
    ULONG allocated_attributes;
    ULONG valid_attributes;
};

struct object_attributes {
    ULONG length;
    ULONG padding;
    uint64_t root_directory;
    uint64_t object_name;
    ULONG attributes;
    ULONG padding2;
    uint64_t security_descriptor;
    uint64_t security_quality_of_service;
};

struct port_message {
    uint16_t data_length;
    uint16_t total_length;
    uint16_t type;
    uint16_t data_info_offset;
    uint64_t client_process_id;
    uint64_t client_thread_id;
    ULONG message_id;
    ULONG reserved;
    uint64_t client_view_size;
};

__declspec(dllimport) ULONG AlpcGetHeaderSize(ULONG attribute_flags);
__declspec(dllimport) NTSTATUS AlpcInitializeMessageAttribute(
    ULONG attribute_flags, struct alpc_message_attributes *buffer,
    SIZE_T buffer_size, SIZE_T *required_buffer_size);
__declspec(dllimport) void *AlpcGetMessageAttribute(
    const struct alpc_message_attributes *buffer, ULONG attribute_flag);
__declspec(dllimport) NTSTATUS ZwAlpcCreatePort(
    uintptr_t *port_handle, const struct object_attributes *attributes,
    const void *port_attributes);
__declspec(dllimport) NTSTATUS ZwAlpcSendWaitReceivePort(
    uintptr_t port_handle, ULONG flags, const struct port_message *send_message,
    const struct alpc_message_attributes *send_attributes,
    struct port_message *receive_message, SIZE_T *buffer_length,
    struct alpc_message_attributes *receive_attributes,
    const int64_t *timeout);
__declspec(dllimport) NTSTATUS ZwClose(uintptr_t handle);
__declspec(dllimport) void KeInitializeEvent(void *event, uint8_t type,
                                            uint8_t state);
__declspec(dllimport) long KeSetEvent(void *event, long increment, uint8_t wait);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *object, long reason, uint8_t mode, uint8_t alertable,
    const int64_t *timeout);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(
    uint8_t mode, uint8_t alertable, const int64_t *interval);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(
    uintptr_t *handle, ULONG access, void *attributes, uintptr_t process,
    void *id, void (*start)(void *), void *context);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS status);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(
    uintptr_t handle, uint8_t alertable, const int64_t *timeout);
__declspec(dllimport) uintptr_t PsGetCurrentProcessId(void);

_Static_assert(sizeof(struct object_attributes) == 0x30,
               "OBJECT_ATTRIBUTES layout");
_Static_assert(sizeof(struct port_message) == 0x28, "PORT_MESSAGE layout");

static void alpc_test_unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = alpc_test_unload;

static SIZE_T expected_header_size(ULONG attribute_flags)
{
    SIZE_T size = (attribute_flags & 0x80000000U) ? 0x20 : 0x08;

    if (attribute_flags & 0x40000000U)
        size += 0x20;
    if (attribute_flags & 0x20000000U)
        size += 0x20;
    if (attribute_flags & 0x10000000U)
        size += 0x18;
    if (attribute_flags & 0x08000000U)
        size += 0x18;
    if (attribute_flags & 0x04000000U)
        size += 0x08;
    if (attribute_flags & 0x02000000U)
        size += 0x08;
    return size;
}

static void fill_bytes(uint8_t *buffer, uint8_t value, SIZE_T length)
{
    for (SIZE_T index = 0; index < length; ++index)
        buffer[index] = value;
}

static int check_buffer_initialization(void)
{
    uint8_t storage[160];
    SIZE_T required;

    for (ULONG combination = 0; combination < 128; ++combination) {
        ULONG flags = combination << 25;
        SIZE_T expected = expected_header_size(flags);
        struct alpc_message_attributes *attributes =
            (struct alpc_message_attributes *)storage;

        if (AlpcGetHeaderSize(flags) != expected)
            return 1;
        fill_bytes(storage, 0xa5, sizeof(storage));
        required = 0xfeedface;
        if ((uint32_t)AlpcInitializeMessageAttribute(
                flags, attributes, expected - 1, &required) !=
                (uint32_t)STATUS_BUFFER_TOO_SMALL || required != expected)
            return 2;
        for (SIZE_T index = 0; index < sizeof(storage); ++index)
            if (storage[index] != 0xa5)
                return 3;

        required = 0xfeedface;
        if ((uint32_t)AlpcInitializeMessageAttribute(
                flags, attributes, expected, &required) !=
                (uint32_t)STATUS_SUCCESS || required != expected ||
            attributes->allocated_attributes != flags ||
            attributes->valid_attributes != 0)
            return 4;
        for (SIZE_T index = sizeof(*attributes); index < sizeof(storage); ++index)
            if (storage[index] != 0xa5)
                return 5;

        required = 0xfeedface;
        if ((uint32_t)AlpcInitializeMessageAttribute(
                flags, 0, expected, &required) !=
                (uint32_t)STATUS_SUCCESS || required != expected)
            return 6;
        required = 0xfeedface;
        if ((uint32_t)AlpcInitializeMessageAttribute(
                flags, 0, expected - 1, &required) !=
                (uint32_t)STATUS_BUFFER_TOO_SMALL || required != expected)
            return 7;
    }
    return 0;
}

static int check_attribute_lookup(void)
{
    static const ULONG flags[] = {
        0x80000000U, 0x40000000U, 0x20000000U, 0x10000000U,
        0x08000000U, 0x04000000U, 0x02000000U,
    };
    static const SIZE_T offsets[] = {8, 32, 64, 96, 120, 144, 152};
    uint8_t storage[160];
    struct alpc_message_attributes *attributes =
        (struct alpc_message_attributes *)storage;

    fill_bytes(storage, 0, sizeof(storage));
    attributes->allocated_attributes = 0xfe000000U;
    attributes->valid_attributes = 0;
    for (SIZE_T index = 0; index < sizeof(flags) / sizeof(flags[0]); ++index)
        if (AlpcGetMessageAttribute(attributes, flags[index]) !=
            storage + offsets[index])
            return 1;

    attributes->allocated_attributes = 0x20000000U;
    if (AlpcGetMessageAttribute(attributes, 0x20000000U) != storage + 8)
        return 2;
    if (AlpcGetMessageAttribute(attributes, 0x40000000U) != 0)
        return 3;
    if (AlpcGetMessageAttribute(attributes, 0) != 0)
        return 4;
    if (AlpcGetMessageAttribute(attributes, 0x60000000U) != 0)
        return 5;
    return 0;
}

struct close_wait_context {
    uint64_t started[3];
    uintptr_t port;
    NTSTATUS status;
    volatile ULONG completed;
};

static void close_wait_worker(void *argument)
{
    struct close_wait_context *context = argument;
    struct port_message message;
    SIZE_T size = sizeof(message);
    const int64_t timeout = -20000000;

    KeSetEvent(context->started, 0, 0);
    context->status = ZwAlpcSendWaitReceivePort(
        context->port, 0, 0, 0, &message, &size, 0, &timeout);
    __atomic_store_n(&context->completed, 1, __ATOMIC_RELEASE);
    PsTerminateSystemThread(0);
}

static int check_close_with_receiver(ULONG port_flags)
{
    static const uint16_t name_text[] = u"\\WhiskyAlpcClose";
    const struct {
        uint16_t length, maximum_length;
        ULONG padding;
        uintptr_t buffer;
    } name = { sizeof(name_text) - 2, sizeof(name_text), 0,
               (uintptr_t)name_text };
    struct object_attributes attributes;
    uint64_t port_attributes[9];
    struct close_wait_context context;
    const int64_t started_timeout = -50000000;
    const int64_t receiver_pause = -500000;
    uintptr_t thread = 0, first_handle = 0;
    ULONG completed_early;
    NTSTATUS started, paused, first_closed, closed, waited, thread_closed;

    fill_bytes((uint8_t *)&attributes, 0, sizeof(attributes));
    attributes.length = sizeof(attributes);
    attributes.attributes = 0x200;
    attributes.object_name = (uintptr_t)&name;
    fill_bytes((uint8_t *)port_attributes, 0, sizeof(port_attributes));
    ((ULONG *)port_attributes)[0] = port_flags;
    ((ULONG *)port_attributes)[1] = 12; /* SECURITY_QUALITY_OF_SERVICE. */
    ((ULONG *)port_attributes)[2] = 2;
    port_attributes[2] = 0x200;
    context.port = 0;
    context.status = STATUS_SUCCESS;
    context.completed = 0;
    KeInitializeEvent(context.started, 0, 0);
    if (ZwAlpcCreatePort(&first_handle, &attributes, port_attributes))
        return 1;
    attributes.attributes |= 0x80; /* OBJ_OPENIF. */
    if ((uint32_t)ZwAlpcCreatePort(&context.port, &attributes, port_attributes) !=
            0x40000000U) {
        ZwClose(first_handle);
        return 2;
    }
    if (PsCreateSystemThread(&thread, 0x100000, 0, 0, 0,
                             close_wait_worker, &context)) {
        ZwClose(first_handle);
        ZwClose(context.port);
        return 2;
    }
    started = KeWaitForSingleObject(context.started, 0, 0, 0,
                                     &started_timeout);
    paused = KeDelayExecutionThread(0, 0, &receiver_pause);
    first_closed = ZwClose(first_handle);
    paused |= KeDelayExecutionThread(0, 0, &receiver_pause);
    completed_early = __atomic_load_n(&context.completed, __ATOMIC_ACQUIRE);
    closed = ZwClose(context.port);
    waited = ZwWaitForSingleObject(thread, 0, 0);
    thread_closed = ZwClose(thread);
    if (started || paused || first_closed || closed || waited || thread_closed)
        return 3;
    if (completed_early)
        return 6;
    if ((uint32_t)context.status != 0xc0000700U) /* STATUS_PORT_CLOSED */
        return 4;
    if ((uint32_t)ZwClose(context.port) != 0xc0000008U)
        return 5;
    return 0;
}

static int check_port_wait_semantics(void)
{
    struct object_attributes object_attributes;
    uint64_t port_attributes[9];
    struct port_message sent_message;
    uint8_t receive_storage[0x320];
    struct port_message *receive_message =
        (struct port_message *)receive_storage;
    struct alpc_message_attributes receive_attributes;
    SIZE_T receive_length;
    int64_t zero_timeout = 0;
    uintptr_t port_handle;
    NTSTATUS status;

    fill_bytes((uint8_t *)&object_attributes, 0, sizeof(object_attributes));
    object_attributes.length = sizeof(object_attributes);
    object_attributes.attributes = 0x200;
    fill_bytes((uint8_t *)port_attributes, 0, sizeof(port_attributes));
    if ((uint32_t)ZwAlpcCreatePort(&port_handle, &object_attributes,
                                   port_attributes) != 0xc000000dU || port_handle)
        return 6;
    port_attributes[2] = 512; /* MaxMessageLength */
    fill_bytes((uint8_t *)&sent_message, 0, sizeof(sent_message));
    sent_message.total_length = sizeof(sent_message);
    sent_message.type = 1;
    receive_attributes.allocated_attributes = 0x20000000U;
    receive_attributes.valid_attributes = 0;
    receive_length = sizeof(receive_storage);
    port_handle = 0;
    if ((uint32_t)ZwAlpcCreatePort(&port_handle, &object_attributes,
                                   port_attributes) != 0 || !port_handle)
        return 1;
    fill_bytes(receive_storage, 0xa5, sizeof(receive_storage));
    status = ZwAlpcSendWaitReceivePort(
        port_handle, 0, 0, 0, receive_message, &receive_length,
        &receive_attributes, &zero_timeout);
    if ((uint32_t)status != 0x00000102U ||
        receive_length != sizeof(receive_storage) ||
        receive_attributes.valid_attributes != 0)
        return 2;
    for (SIZE_T index = 0; index < sizeof(receive_storage); ++index)
        if (receive_storage[index] != 0xa5)
            return 3;

    status = ZwAlpcSendWaitReceivePort(
        port_handle, 0, &sent_message, 0, 0, 0, 0, 0);
    if ((uint32_t)status != 0xc0000037U)
        return 4;
    if ((uint32_t)ZwClose(port_handle) != 0)
        return 5;
    return 0;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    int result;

    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)alpc_test_unload;
    if (relocation_anchor != alpc_test_unload)
        return (NTSTATUS)0xc0020930U;
    result = check_buffer_initialization();
    if (result)
        return (NTSTATUS)(0xc0020940U + (ULONG)result);
    result = check_attribute_lookup();
    if (result)
        return (NTSTATUS)(0xc0020950U + (ULONG)result);
    result = check_port_wait_semantics();
    if (result)
        return (NTSTATUS)(0xc0020960U + (ULONG)result);
    result = check_close_with_receiver(0x100000);
    if (result)
        return (NTSTATUS)(0xc0020970U + (ULONG)result);
    if (PsGetCurrentProcessId() == 4) {
        result = check_close_with_receiver(0);
        if (result)
            return (NTSTATUS)(0xc0020980U + (ULONG)result);
    }
    return STATUS_SUCCESS;
}
