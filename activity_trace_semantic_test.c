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

__declspec(dllimport) NTSTATUS EtwRegister(const struct guid *provider_id,
                                            enable_callback callback,
                                            void *context,
                                            REGHANDLE *registration_handle);
__declspec(dllimport) NTSTATUS EtwSetInformation(REGHANDLE registration_handle,
                                                  ULONG information_class,
                                                  const void *information,
                                                  ULONG information_length);
__declspec(dllimport) NTSTATUS EtwUnregister(REGHANDLE registration_handle);
__declspec(dllimport) UCHAR IoIsActivityTracingEnabled(void);
__declspec(dllimport) UCHAR PoEnergyEstimationEnabled(void);
__declspec(dllimport) void PsUpdateComponentPower(void *process,
                                                   ULONG operation,
                                                   ULONGLONG amount);

static const struct guid provider_id = {
    0x732d94c1, 0x1758, 0x4a83,
    { 0x90, 0x21, 0xd3, 0x55, 0x6c, 0x88, 0x1e, 0xa4 }
};
static ULONG callback_count;
static REGHANDLE registration_handle;
static volatile ULONGLONG force_base_relocation =
    (ULONGLONG)(void *)&callback_count;

static void DriverUnload(void *driver_object)
{
    (void)driver_object;
}

static void provider_callback(const struct guid *source_id, ULONG is_enabled,
                              UCHAR level, ULONGLONG match_any_keyword,
                              ULONGLONG match_all_keyword,
                              const void *filter_data, void *callback_context)
{
    (void)source_id;
    (void)is_enabled;
    (void)level;
    (void)match_any_keyword;
    (void)match_all_keyword;
    (void)filter_data;
    (void)callback_context;
    callback_count++;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    UCHAR process[0x8f2];
    UCHAR enabled = 1;
    UCHAR disabled = 0;
    NTSTATUS status;

    (void)driver_object;
    (void)registry_path;
    *(void (**)(void *))((UCHAR *)driver_object + 0x68) = DriverUnload;
    if (!force_base_relocation)
        return STATUS_INVALID_PARAMETER;
    if (IoIsActivityTracingEnabled())
        return (NTSTATUS)0xc0011001L;
    if (PoEnergyEstimationEnabled())
        return (NTSTATUS)0xc0011007L;
    PsUpdateComponentPower(NULL, 1, 0x123456789abcdef0ULL);
    process[0x8e8] = 0;
    process[0x8e9] = 0;
    process[0x8ea] = 0;
    process[0x8eb] = 0;
    process[0x8ec] = 0;
    process[0x8ed] = 0;
    process[0x8ee] = 0;
    process[0x8e0] = 0xa5;
    process[0x8f1] = 0x5a;
    PsUpdateComponentPower(process, 1, 0x123456789abcdef0ULL);
    if (process[0x8e0] != 0xa5 || process[0x8f1] != 0x5a)
        return (NTSTATUS)0xc0011008L;
    status = EtwRegister(&provider_id, provider_callback, NULL,
                         &registration_handle);
    if (status || !registration_handle || IoIsActivityTracingEnabled())
        return status ? status : (NTSTATUS)0xc0011002L;
    if (EtwSetInformation(registration_handle, 3, &enabled, sizeof(enabled)) ||
        IoIsActivityTracingEnabled() || callback_count)
        return (NTSTATUS)0xc0011003L;
    if (EtwSetInformation(registration_handle, 3, &disabled, sizeof(disabled)) ||
        IoIsActivityTracingEnabled() || callback_count)
        return (NTSTATUS)0xc0011004L;
    status = EtwUnregister(registration_handle);
    registration_handle = 0;
    if (status != STATUS_SUCCESS || IoIsActivityTracingEnabled() ||
        callback_count)
        return (NTSTATUS)0xc0011005L;
    if (EtwUnregister(0) != STATUS_INVALID_HANDLE)
        return (NTSTATUS)0xc0011006L;
    return STATUS_SUCCESS;
}
