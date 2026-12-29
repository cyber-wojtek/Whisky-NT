typedef unsigned long ULONG;
typedef unsigned long long ULONGLONG;
typedef long NTSTATUS;

#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bb)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034)

typedef struct _DRIVER_OBJECT_PREFIX {
    unsigned char prefix[0x68];
    void (*unload)(void *);
} DRIVER_OBJECT_PREFIX;

extern NTSTATUS ZwQueryWnfStateData(const ULONGLONG *, const void *,
                                    const void *, ULONG *, void *, ULONG *);

static void wnf_test_unload(void *driver)
{
    (void)driver;
}

static void (*volatile wnf_test_unload_pointer)(void *) = wnf_test_unload;

NTSTATUS DriverEntry(DRIVER_OBJECT_PREFIX *driver, void *registry_path)
{
    ULONGLONG missing_name = 0;
    ULONG stamp = 0x13579bdf;
    ULONG size = 0;
    NTSTATUS status;

    (void)registry_path;
    driver->unload = wnf_test_unload_pointer;
    status = ZwQueryWnfStateData(&missing_name, 0, (void *)1,
                                 &stamp, 0, &size);
    if (status != STATUS_NOT_SUPPORTED || stamp != 0x13579bdf || size != 0)
        return (NTSTATUS)0xc0020001;
    status = ZwQueryWnfStateData(&missing_name, 0, 0, &stamp, 0, &size);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND || size != 0)
        return (NTSTATUS)0xc0020002;
    return 0;
}
