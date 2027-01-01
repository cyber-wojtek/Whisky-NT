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
__declspec(dllimport) void *PsGetCurrentProcess(void);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);
__declspec(dllimport) UCHAR KfRaiseIrql(UCHAR level);
__declspec(dllimport) void KeLowerIrql(UCHAR level);
__declspec(dllimport) ULONG DbgPrintEx(ULONG component, ULONG level,
                                     const char *format, ...);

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

static ULONGLONG flags(void)
{
    ULONGLONG value;
    __asm__ volatile("pushfq; popq %0" : "=r"(value));
    return value;
}

static NTSTATUS component_power_calls(UCHAR *process)
{
    void *current = PsGetCurrentProcess();
    for (ULONG level = 0; level <= 2; ++level) {
        UCHAR previous = KfRaiseIrql((UCHAR)level);
        ULONGLONG interrupt_flag = flags() & 0x200;
        ULONG valid = 1;

        for (ULONG call = 0; call < 32; ++call) {
            ULONG operation = call < 16 ? call % 4 : 0xffffffff;
            ULONGLONG amount = call & 1 ? 0xffffffffffffffffULL : 0;

            PsUpdateComponentPower(NULL, operation, amount);
            PsUpdateComponentPower(process, operation, amount);
            PsUpdateComponentPower(current, operation, amount);
            if (KeGetCurrentIrql() != level || (flags() & 0x200) != interrupt_flag)
                valid = 0;
        }
        KeLowerIrql(previous);
        if (!valid)
            return (NTSTATUS)0xc0011009L;
        DbgPrintEx(0, 0, "W079 cold calls irql=%u null=32 explicit=32 current=32 state=preserved\n", level);
    }
    return STATUS_SUCCESS;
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
    for (ULONG i = 0; i < sizeof(process); ++i)
        process[i] = i >= 0x8e8 && i < 0x8f0 ? 0 : 0xa5;
    status = component_power_calls(process);
    if (status)
        return status;
    for (ULONG i = 0; i < sizeof(process); ++i)
        if (process[i] != (i >= 0x8e8 && i < 0x8f0 ? 0 : 0xa5))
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
