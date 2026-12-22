typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;
typedef void *PVOID;
typedef struct _DRIVER_OBJECT {
    unsigned char reserved[0x68];
    void (*DriverUnload)(struct _DRIVER_OBJECT *driver);
} DRIVER_OBJECT;
typedef struct _IO_REMOVE_LOCK {
    UCHAR Removed;
    UCHAR Reserved[3];
    long IoCount;
    unsigned char RemoveEvent[0x18];
} IO_REMOVE_LOCK;

__declspec(dllimport) void IoInitializeRemoveLockEx(
    IO_REMOVE_LOCK *lock, ULONG tag, ULONG max_locked_minutes,
    ULONG high_watermark, ULONG size);
__declspec(dllimport) NTSTATUS IoAcquireRemoveLockEx(
    IO_REMOVE_LOCK *lock, PVOID tag, const char *file, ULONG line, ULONG size);
__declspec(dllimport) void IoReleaseRemoveLockEx(
    IO_REMOVE_LOCK *lock, PVOID tag, ULONG size);
__declspec(dllimport) void IoReleaseRemoveLockAndWaitEx(
    IO_REMOVE_LOCK *lock, PVOID tag, ULONG size);

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_DELETE_PENDING ((NTSTATUS)0xc0000056L)
#define REMOVE_LOCK_SIZE ((ULONG)0x20)

static IO_REMOVE_LOCK lock;
static const char file_name[] = "remove_lock_semantic_test.c";
static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&lock;

static void DriverUnload(DRIVER_OBJECT *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry_path)
{
    NTSTATUS status;

    (void)registry_path;
    if (force_base_relocation != (unsigned long long)(void *)&lock)
        return (NTSTATUS)0xc0010200L;
    driver->DriverUnload = DriverUnload;
    IoInitializeRemoveLockEx(&lock, 0x6b636f4c, 0, 0, REMOVE_LOCK_SIZE);
    if (lock.Removed || lock.IoCount != 1)
        return (NTSTATUS)0xc0010201L;

    status = IoAcquireRemoveLockEx(&lock, driver, file_name, 51,
                                   REMOVE_LOCK_SIZE);
    if (status || lock.IoCount != 2)
        return (NTSTATUS)0xc0010202L;
    IoReleaseRemoveLockEx(&lock, driver, REMOVE_LOCK_SIZE);
    if (lock.IoCount != 1)
        return (NTSTATUS)0xc0010203L;

    IoReleaseRemoveLockAndWaitEx(&lock, driver, REMOVE_LOCK_SIZE);
    if (!lock.Removed || lock.IoCount != 0)
        return (NTSTATUS)0xc0010204L;
    if (IoAcquireRemoveLockEx(&lock, driver, file_name, 80,
                              REMOVE_LOCK_SIZE) != STATUS_DELETE_PENDING)
        return (NTSTATUS)0xc0010205L;
    return STATUS_SUCCESS;
}
