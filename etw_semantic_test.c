typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long long ULONGLONG;
typedef long NTSTATUS;
typedef ULONGLONG REGHANDLE;

#define NULL ((void *)0)
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xc0000008L)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000dL)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xc0000010L)
#define STATUS_FILE_CORRUPT_ERROR ((NTSTATUS)0xc0000102L)

struct guid {
    ULONG data1;
    USHORT data2;
    USHORT data3;
    UCHAR data4[8];
};

typedef void (*enable_callback)(const struct guid *source_id,
                                ULONG is_enabled, UCHAR level,
                                ULONGLONG match_any_keyword,
                                ULONGLONG match_all_keyword,
                                const void *filter_data,
                                void *callback_context);

struct event_descriptor {
    USHORT id;
    UCHAR version;
    UCHAR channel;
    UCHAR level;
    UCHAR opcode;
    USHORT task;
    ULONGLONG keyword;
};

struct event_data_descriptor {
    ULONGLONG pointer;
    ULONG size;
    ULONG reserved;
};

__declspec(dllimport) NTSTATUS EtwRegister(const struct guid *provider_id,
                                            enable_callback callback,
                                            void *context,
                                            REGHANDLE *registration_handle);
__declspec(dllimport) NTSTATUS EtwSetInformation(REGHANDLE registration_handle,
                                                  ULONG information_class,
                                                  const void *information,
                                                  ULONG information_length);
__declspec(dllimport) NTSTATUS EtwUnregister(REGHANDLE registration_handle);
__declspec(dllimport) UCHAR EtwEventEnabled(
    REGHANDLE registration_handle,
    const struct event_descriptor *descriptor);
__declspec(dllimport) NTSTATUS EtwWrite(
    REGHANDLE registration_handle, const struct event_descriptor *descriptor,
    const struct guid *activity, ULONG data_count, const struct event_data_descriptor *data);
__declspec(dllimport) NTSTATUS EtwWriteTransfer(
    REGHANDLE registration_handle, const struct event_descriptor *descriptor,
    const struct guid *activity, const struct guid *related_activity,
    ULONG data_count, const struct event_data_descriptor *data);
__declspec(dllimport) UCHAR KfRaiseIrql(UCHAR level);
__declspec(dllimport) void KeLowerIrql(UCHAR level);
__declspec(dllimport) void KeInitializeEvent(void *event, UCHAR type, UCHAR state);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *event, long reason, UCHAR mode, UCHAR alertable, const long long *timeout);
__declspec(dllimport) long KeSetEvent(void *event, long increment, UCHAR wait);
__declspec(dllimport) NTSTATUS KeDelayExecutionThread(
    UCHAR mode, UCHAR alertable, const long long *interval);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(
    void **handle, ULONG access, void *attributes, void *process, void *id,
    void (*start)(void *), void *context);
__declspec(dllimport) NTSTATUS PsTerminateSystemThread(NTSTATUS status);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(
    void *handle, UCHAR alertable, const long long *timeout);
__declspec(dllimport) NTSTATUS ZwClose(void *handle);

static const struct guid provider_id = {
    0x12345678, 0x9abc, 0x4def,
    { 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef }
};
static ULONG callback_count;
static ULONG callback_error;
static REGHANDLE unload_handle;
static ULONG callback_context_value = 0x65a39c17;
static volatile ULONGLONG force_base_relocation =
    (ULONGLONG)(void *)&callback_count;
static ULONGLONG transfer_started[3];
static ULONG transfer_stopped, transfer_failure;
static REGHANDLE transfer_handle;

static void callback(const struct guid *source_id, ULONG is_enabled,
                     UCHAR level, ULONGLONG match_any_keyword,
                     ULONGLONG match_all_keyword, const void *filter_data,
                     void *context)
{
    ++callback_count;
    if (!source_id || source_id->data1 != provider_id.data1 ||
        source_id->data2 != provider_id.data2 ||
        source_id->data3 != provider_id.data3 ||
        is_enabled > 1 || level || match_any_keyword || match_all_keyword ||
        filter_data || context != &callback_context_value)
        callback_error = 1;
}

static void DriverUnload(void *driver_object)
{
    (void)driver_object;
    EtwUnregister(unload_handle);
}

static void transfer_worker(void *context)
{
    const long long pause = -10000;
    NTSTATUS status;

    (void)context;
    if (EtwWriteTransfer(transfer_handle, NULL, NULL, NULL, 0, NULL))
        transfer_failure = 1;
    KeSetEvent(transfer_started, 0, 0);
    while (!__atomic_load_n(&transfer_stopped, __ATOMIC_ACQUIRE)) {
        status = EtwWriteTransfer(transfer_handle, NULL, NULL, NULL, 0, NULL);
        if (status && status != STATUS_INVALID_HANDLE)
            transfer_failure = 1;
        if (KeDelayExecutionThread(0, 0, &pause))
            break;
    }
    if (EtwWriteTransfer(transfer_handle, NULL, NULL, NULL, 0, NULL) !=
            STATUS_INVALID_HANDLE)
        transfer_failure = 1;
    PsTerminateSystemThread(0);
}

static NTSTATUS test_transfer_rundown(REGHANDLE handle)
{
    const long long timeout = -50000000;
    void *worker = NULL;
    NTSTATUS status, unregistered, waited, closed;

    KeInitializeEvent(transfer_started, 0, 0);
    transfer_handle = handle;
    transfer_stopped = transfer_failure = 0;
    status = PsCreateSystemThread(&worker, 0x100000, NULL, NULL, NULL,
                                  transfer_worker, NULL);
    if (status)
        return status;
    status = KeWaitForSingleObject(transfer_started, 0, 0, 0, &timeout);
    unregistered = EtwUnregister(handle);
    __atomic_store_n(&transfer_stopped, 1, __ATOMIC_RELEASE);
    waited = ZwWaitForSingleObject(worker, 0, NULL);
    closed = ZwClose(worker);
    if (status || unregistered || waited || closed || transfer_failure)
        return (NTSTATUS)0xc0010017L;
    return STATUS_SUCCESS;
}

#ifdef WHISKY_ETW_OBSERVER_TEST
/* Enable whisky_ntmm/whisky_etw before invoking this separate fixture.
 * The existing disabled-provider and unregister tests remain independent. */
NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    static UCHAR bytes[2049];
    static const struct guid related = { 0x76543210, 1, 2, { 3 } };
    struct event_descriptor event = { 0x6142, 1, 0, 4, 0, 7, 0x20 };
    struct event_data_descriptor data[2] = {
        { (ULONGLONG)bytes, 511, 0 },
        { (ULONGLONG)(bytes + 511), 1538, 0 }
    };
    NTSTATUS status;

    (void)registry_path;
    (void)force_base_relocation;
    for (ULONG i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (UCHAR)(i * 37 + i / 1024);
    status = EtwRegister(&provider_id, NULL, NULL, &unload_handle);
    if (status)
        return status;
    if (!EtwEventEnabled(unload_handle, &event) ||
        EtwWrite(unload_handle, &event, &provider_id, 2, data) ||
        EtwWriteTransfer(unload_handle, &event, &provider_id, &related, 2, data) ||
        EtwWrite(unload_handle, &event, NULL, 0, NULL) ||
        EtwWrite(unload_handle, &event, NULL, 129, NULL) != STATUS_INVALID_PARAMETER) {
        EtwUnregister(unload_handle);
        return (NTSTATUS)0xc0010019L;
    }
    *(void (**)(void *))((UCHAR *)driver_object + 0x68) = DriverUnload;
    return STATUS_SUCCESS;
}
#else
NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    REGHANDLE handle = 0;
    UCHAR enabled = 1;
    UCHAR disabled = 0;
    UCHAR invalid = 2;
    UCHAR traits[3] = { 3, 0, 0 };
    UCHAR malformed_traits[3] = { 4, 0, 0 };
    static const char event_payload[] = "Whisky ETW payload";
    struct event_descriptor event = { 0x1234, 1, 0, 4, 0, 7, 0x20 };
    struct event_data_descriptor event_data = {
        (ULONGLONG)(void *)event_payload, sizeof(event_payload) - 1, 0
    };
    NTSTATUS status;

    (void)registry_path;
    if (!force_base_relocation)
        return STATUS_INVALID_PARAMETER;
    status = EtwRegister(&provider_id, callback, &callback_context_value,
                         &handle);
    if (status || !handle)
        return status ? status : (NTSTATUS)0xc0010001L;
    if (EtwEventEnabled(handle, &event) ||
        EtwEventEnabled(0xdead, &event) ||
        EtwEventEnabled(handle, NULL))
        return (NTSTATUS)0xc0010013L;
    if (EtwSetInformation(0, 3, &enabled, 1) != STATUS_INVALID_HANDLE ||
        EtwSetInformation(handle, 4, &enabled, 1) !=
            STATUS_INVALID_DEVICE_REQUEST ||
        EtwSetInformation(handle, 2, malformed_traits,
                          sizeof(malformed_traits)) != STATUS_FILE_CORRUPT_ERROR)
        return (NTSTATUS)0xc001000bL;
    if (EtwSetInformation(handle, 2, traits, 2) !=
        STATUS_INVALID_PARAMETER ||
        EtwSetInformation(handle, 2, traits, 32768) !=
        STATUS_INVALID_PARAMETER ||
        EtwSetInformation(handle, 2, traits, sizeof(traits)))
        return (NTSTATUS)0xc0010009L;
    if (EtwSetInformation(handle, 2, traits, sizeof(traits)) == 0)
        return (NTSTATUS)0xc001000aL;
    if (EtwSetInformation(handle, 3, &enabled, 0) !=
        STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010002L;
    if (EtwSetInformation(handle, 3, &invalid, 1) !=
        STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010003L;
    if (EtwSetInformation(handle, 3, &enabled, 1) || callback_count != 0 ||
        callback_error)
        return (NTSTATUS)0xc0010004L;
    if (EtwWrite(handle, &event, &provider_id, 1, &event_data) != STATUS_SUCCESS ||
        EtwWrite(0xdead, &event, NULL, 1, &event_data) != STATUS_INVALID_HANDLE)
        return (NTSTATUS)0xc0010012L;
    if (EtwWriteTransfer(handle, &event, &provider_id, &provider_id, 1,
                         &event_data) != STATUS_SUCCESS ||
        EtwWriteTransfer(0, &event, NULL, NULL, 0, NULL) != STATUS_INVALID_HANDLE ||
        EtwWriteTransfer(0xdead, &event, NULL, NULL, 0, NULL) != STATUS_INVALID_HANDLE)
        return (NTSTATUS)0xc0010014L;
    UCHAR previous_irql = KfRaiseIrql(15);
    NTSTATUS ordinary_write = EtwWrite(handle, &event, &provider_id, 1, &event_data);
    NTSTATUS transfer_write = EtwWriteTransfer(handle, &event, &provider_id,
                                                NULL, 1, &event_data);
    KeLowerIrql(previous_irql);
    if (ordinary_write || transfer_write)
        return (NTSTATUS)0xc0010015L;
    if (EtwSetInformation(handle, 3, &enabled, 1) || callback_count != 0)
        return (NTSTATUS)0xc0010005L;
    if (EtwSetInformation(handle, 3, &disabled, 1) || callback_count != 0 ||
        callback_error)
        return (NTSTATUS)0xc0010006L;
    if (test_transfer_rundown(handle))
        return (NTSTATUS)0xc0010007L;
    handle = 0;
    if (EtwRegister(&provider_id, NULL, &callback_context_value, &handle) !=
            STATUS_INVALID_PARAMETER || handle != 0)
        return (NTSTATUS)0xc0010010L;
    if (EtwRegister(&provider_id, NULL, NULL, &handle) || !handle ||
        EtwUnregister(handle))
        return (NTSTATUS)0xc0010011L;
    if (EtwSetInformation(handle, 3, &enabled, 1) !=
        STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010008L;
    if (EtwWriteTransfer(handle, &event, NULL, NULL, 0, NULL) != STATUS_INVALID_HANDLE)
        return (NTSTATUS)0xc0010016L;
    /* Leave this callback-free registration for image retirement. */
    if (EtwRegister(&provider_id, NULL, NULL, &handle) || !handle)
        return (NTSTATUS)0xc0010018L;
    status = EtwRegister(&provider_id, callback, &callback_context_value,
                         &unload_handle);
    if (status || !unload_handle)
        return (NTSTATUS)0xc001000cL;
    *(void (**)(void *))((UCHAR *)driver_object + 0x68) = DriverUnload;
    return STATUS_SUCCESS;
}

#endif
