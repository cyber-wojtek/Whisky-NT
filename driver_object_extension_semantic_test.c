typedef unsigned long ULONG;
typedef long NTSTATUS;
typedef void *PVOID;
typedef struct _DRIVER_OBJECT {
    unsigned char reserved[0x68];
    void (*DriverUnload)(struct _DRIVER_OBJECT *driver);
} DRIVER_OBJECT;

__declspec(dllimport) NTSTATUS IoAllocateDriverObjectExtension(
    DRIVER_OBJECT *driver, PVOID client_id, ULONG size, PVOID *extension);
__declspec(dllimport) PVOID IoGetDriverObjectExtension(
    DRIVER_OBJECT *driver, PVOID client_id);
__declspec(dllimport) void IoFreeDriverObjectExtension(
    DRIVER_OBJECT *driver, PVOID client_id);

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)

static const unsigned char client_id;
static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&client_id;

static int is_zeroed(const unsigned char *bytes, ULONG length)
{
    for (ULONG index = 0; index < length; ++index)
        if (bytes[index])
            return 0;
    return 1;
}

static void DriverUnload(DRIVER_OBJECT *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry_path)
{
    unsigned char *extension = 0;
    unsigned char *duplicate = 0;
    unsigned char *replacement = 0;
    NTSTATUS status;

    (void)registry_path;
    driver->DriverUnload = DriverUnload;
    if (force_base_relocation != (unsigned long long)(void *)&client_id)
        return (NTSTATUS)0xc0010100L;
    status = IoAllocateDriverObjectExtension(
        driver, (PVOID)&client_id, 32, (PVOID *)&extension);
    if (status != STATUS_SUCCESS || !extension || !is_zeroed(extension, 32))
        return (NTSTATUS)0xc0010101L;

    extension[0] = 0x5a;
    status = IoAllocateDriverObjectExtension(
        driver, (PVOID)&client_id, 64, (PVOID *)&duplicate);
    if (status != STATUS_OBJECT_NAME_EXISTS || duplicate != extension ||
        IoGetDriverObjectExtension(driver, (PVOID)&client_id) != extension)
        return (NTSTATUS)0xc0010102L;

    IoFreeDriverObjectExtension(driver, (PVOID)&client_id);
    if (IoGetDriverObjectExtension(driver, (PVOID)&client_id))
        return (NTSTATUS)0xc0010103L;

    status = IoAllocateDriverObjectExtension(
        driver, (PVOID)&client_id, 32, (PVOID *)&replacement);
    if (status != STATUS_SUCCESS || !replacement ||
        !is_zeroed(replacement, 32))
        return (NTSTATUS)0xc0010104L;
    IoFreeDriverObjectExtension(driver, (PVOID)&client_id);
    return IoGetDriverObjectExtension(driver, (PVOID)&client_id) ?
           (NTSTATUS)0xc0010105L : STATUS_SUCCESS;
}
