typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long long ULONGLONG;
typedef long NTSTATUS;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_PENDING ((NTSTATUS)0x103)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xc0000023L)
#define STATUS_DEVICE_NOT_READY ((NTSTATUS)0xc00000a3L)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000dL)
#define FILE_DEVICE_DISK 7
#define IRP_MJ_DEVICE_CONTROL 14
#define IOCTL_STORAGE_GET_DEVICE_NUMBER 0x002d1080
#define IOCTL_DISK_GET_DRIVE_GEOMETRY 0x00070000
#define IOCTL_DISK_GET_DRIVE_LAYOUT_EX 0x00070050

struct device_object;
typedef NTSTATUS (*dispatch_routine)(struct device_object *, void *);

struct driver_object {
    UCHAR prefix[0x70];
    dispatch_routine major_function[28];
};

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    USHORT *buffer;
};

__declspec(dllimport) NTSTATUS IoCreateArcName(struct device_object *device);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    struct driver_object *driver, ULONG extension_size,
    struct unicode_string *name, ULONG device_type,
    ULONG characteristics, UCHAR exclusive, struct device_object **device);
__declspec(dllimport) void IoDeleteDevice(struct device_object *device);
__declspec(dllimport) void IoCompleteRequest(void *irp, UCHAR priority_boost);

static ULONG reply_mode;
static ULONG disk_number;
static ULONG layout_calls;
static volatile ULONGLONG force_base_relocation =
    (ULONGLONG)(void *)&reply_mode;

static ULONG read_u32(const UCHAR *address)
{
    return (ULONG)address[0] | ((ULONG)address[1] << 8) |
           ((ULONG)address[2] << 16) | ((ULONG)address[3] << 24);
}

static void write_u32(UCHAR *address, ULONG value)
{
    address[0] = (UCHAR)value;
    address[1] = (UCHAR)(value >> 8);
    address[2] = (UCHAR)(value >> 16);
    address[3] = (UCHAR)(value >> 24);
}

static NTSTATUS dispatch_device_control(struct device_object *device,
                                        void *irp)
{
    UCHAR *packet = (UCHAR *)irp;
    UCHAR *stack = *(UCHAR **)(packet + 0xb8);
    UCHAR *buffer = *(UCHAR **)(packet + 0x18);
    ULONG code = read_u32(stack + 0x18);
    ULONG status = STATUS_SUCCESS;
    ULONGLONG information = 0;
    ULONG pending = 0;

    (void)device;
    if (code == IOCTL_STORAGE_GET_DEVICE_NUMBER) {
        if (reply_mode == 4) {
            status = STATUS_DEVICE_NOT_READY;
        } else {
            write_u32(buffer, 0);
            write_u32(buffer + 4, disk_number);
            write_u32(buffer + 8, 0);
            information = 12;
            pending = reply_mode == 1;
        }
    } else if (code == IOCTL_DISK_GET_DRIVE_GEOMETRY) {
        if (reply_mode == 2) {
            information = 8;
        } else {
            information = 24;
            write_u32(buffer + 8, 3);
            write_u32(buffer + 12, 32);
            write_u32(buffer + 16, 63);
            write_u32(buffer + 20, 512);
        }
    } else if (code == IOCTL_DISK_GET_DRIVE_LAYOUT_EX) {
        ++layout_calls;
        if (reply_mode == 3 && layout_calls == 1) {
            status = STATUS_BUFFER_TOO_SMALL;
            information = 0x2000;
        } else {
            write_u32(buffer, 0);
            write_u32(buffer + 4, 2);
            write_u32(buffer + 48 + 24, 1);
            write_u32(buffer + 48 + 0x90 + 24, 2);
            information = 48 + 2 * 0x90;
        }
    } else {
        status = STATUS_INVALID_PARAMETER;
    }

    write_u32(packet + 0x30, status);
    *(ULONGLONG *)(packet + 0x38) = information;
    IoCompleteRequest(irp, 0);
    return pending ? STATUS_PENDING : (NTSTATUS)status;
}

static NTSTATUS run_case(struct driver_object *driver,
                         struct device_object *device, ULONG mode,
                         ULONG number)
{
    reply_mode = mode;
    disk_number = number;
    layout_calls = 0;
    return IoCreateArcName(device);
}

static NTSTATUS replace_device(struct driver_object *driver,
                               struct device_object **device)
{
    IoDeleteDevice(*device);
    *device = 0;
    return IoCreateDevice(driver, 0, 0, FILE_DEVICE_DISK, 0, 0, device);
}

static void DriverUnload(struct driver_object *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(struct driver_object *driver, void *registry_path)
{
    struct device_object *device = 0;
    NTSTATUS status;

    (void)registry_path;
    if (!force_base_relocation)
        return STATUS_INVALID_PARAMETER;
    *(void (**)(struct driver_object *))((UCHAR *)driver + 0x68) =
        DriverUnload;
    driver->major_function[IRP_MJ_DEVICE_CONTROL] = dispatch_device_control;
    status = IoCreateDevice(driver, 0, 0, FILE_DEVICE_DISK, 0, 0, &device);
    if (status < 0)
        return status;

    status = run_case(driver, device, 0, 12);
    if (status != STATUS_SUCCESS)
        goto out;
    status = IoCreateArcName(device);
    if (status != STATUS_SUCCESS)
        goto out;
    status = replace_device(driver, &device);
    if (status < 0)
        goto out;
    status = run_case(driver, device, 1, 13);
    if (status != STATUS_SUCCESS)
        goto out;
    status = replace_device(driver, &device);
    if (status < 0)
        goto out;
    status = run_case(driver, device, 2, 14);
    if (status != STATUS_BUFFER_TOO_SMALL)
        status = (NTSTATUS)0xc0012001L;
    else
        status = STATUS_SUCCESS;
    if (status != STATUS_SUCCESS)
        goto out;
    status = run_case(driver, device, 4, 15);
    if (status != STATUS_DEVICE_NOT_READY)
        status = (NTSTATUS)0xc0012002L;
    else
        status = STATUS_SUCCESS;
    if (status != STATUS_SUCCESS)
        goto out;
    status = run_case(driver, device, 3, 16);
    if (status != STATUS_SUCCESS || layout_calls != 2)
        status = (NTSTATUS)0xc0012003L;
    else
        status = STATUS_SUCCESS;

out:
    IoDeleteDevice(device);
    return status;
}
