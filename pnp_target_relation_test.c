#include <stdint.h>

typedef uint8_t UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef uint64_t ULONGLONG;
typedef int32_t NTSTATUS;

#define NULL ((void *)0)
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000dL)
#define STATUS_NO_SUCH_DEVICE ((NTSTATUS)0xc000000eL)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xc0000010L)
#define STATUS_PENDING ((NTSTATUS)0x103L)

void *memset(void *destination, int value, uint64_t length)
{
    UCHAR *bytes = destination;
    for (uint64_t index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}
struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    const USHORT *buffer;
};

struct driver_object_layout {
    UCHAR reserved0[0x70];
    void *major_function[28];
};

struct irp_stack_location {
    UCHAR major;
    UCHAR minor;
    UCHAR flags;
    UCHAR control;
    ULONG padding;
    union {
        struct { ULONG type; } query_device_relations;
        UCHAR parameters[0x18];
    } parameters;
    UCHAR reserved[0x48 - 0x20];
    void *device_object;
    void *file_object;
};

struct io_status_block {
    NTSTATUS status;
    ULONG padding;
    ULONGLONG information;
};

struct device_relations {
    ULONG count;
    ULONG reserved;
    void *objects[1];
};

struct target_device_custom_notification {
    USHORT version;
    USHORT size;
    UCHAR event[16];
    void *file_object;
    int32_t name_buffer_offset;
    UCHAR data[8];
};

__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *driver, ULONG extension_size, struct unicode_string *name,
    ULONG device_type, ULONG characteristics, UCHAR exclusive, void **device);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *source,
                                                        void *target);
__declspec(dllimport) void IoDetachDevice(void *target);
__declspec(dllimport) void IoDeleteDevice(void *device);
__declspec(dllimport) NTSTATUS IoGetDeviceObjectPointer(
    struct unicode_string *name, ULONG access, void **file, void **device);
__declspec(dllimport) NTSTATUS IoReportDetectedDevice(
    void *driver, ULONG bus_type, ULONG bus_number, ULONG slot,
    void *resources, void *requirements, UCHAR assigned, void **device);
__declspec(dllimport) NTSTATUS IoRegisterPlugPlayNotification(
    ULONG category, ULONG flags, void *category_data, void *driver,
    NTSTATUS (*callback)(void *, void *), void *context, void **entry);
__declspec(dllimport) NTSTATUS IoUnregisterPlugPlayNotification(void *entry);
__declspec(dllimport) NTSTATUS IoReportTargetDeviceChange(
    void *device, const void *notification);
__declspec(dllimport) void IofCompleteRequest(void *irp, UCHAR boost);
__declspec(dllimport) void *ExAllocatePoolWithTag(ULONG pool_type,
                                                  ULONGLONG size, ULONG tag);
__declspec(dllimport) void ObfReferenceObject(void *object);
__declspec(dllimport) long ObfDereferenceObject(void *object);
__declspec(dllimport) void *IoGetRelatedDeviceObject(void *file);

static void *target_pdo;
static volatile ULONG target_callback_count;
static volatile UCHAR target_callback_valid;
static void *target_file;
static void *target_fdo;
static void *target_registration;
static NTSTATUS target_dispatch(void *device, void *irp);
static struct unicode_string target_name;
static USHORT target_name_buffer[] = L"\\Device\\WhiskyTargetRelation";
static NTSTATUS (*volatile force_base_relocation)(void *, void *) =
    target_dispatch;

static NTSTATUS target_dispatch(void *device, void *irp)
{
    struct irp_stack_location *stack =
        *(struct irp_stack_location **)((UCHAR *)irp + 0xb8);

    if (stack->major == 0x1b && stack->minor == 0x07 &&
        stack->parameters.query_device_relations.type == 4) {
        struct device_relations *relations = ExAllocatePoolWithTag(
            0, sizeof(*relations), 0x7254506e);

        if (!relations)
            return (NTSTATUS)0xc000009aL;
        relations->count = 1;
        relations->reserved = 0;
        relations->objects[0] = target_pdo;
        ObfReferenceObject(target_pdo);
        *(NTSTATUS *)((UCHAR *)irp + 0x30) = STATUS_SUCCESS;
        *(ULONGLONG *)((UCHAR *)irp + 0x38) =
            (ULONGLONG)(uintptr_t)relations;
        IofCompleteRequest(irp, 0);
        return STATUS_SUCCESS;
    }

    *(NTSTATUS *)((UCHAR *)irp + 0x30) =
        stack->major == 0 ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST;
    *(ULONGLONG *)((UCHAR *)irp + 0x38) = 0;
    IofCompleteRequest(irp, 0);
    (void)device;
    return STATUS_SUCCESS;
}

static NTSTATUS target_notification_callback(void *notification, void *context)
{
    struct target_device_custom_notification captured;
    const UCHAR *bytes = notification;

    (void)context;
    ++target_callback_count;
    target_callback_valid = 0;
    for (ULONG index = 0; index < sizeof(captured); ++index)
        ((UCHAR *)&captured)[index] = bytes[index];
    if (captured.version == 1 && captured.size == sizeof(captured) &&
        captured.file_object == target_file &&
        captured.name_buffer_offset == -1 && captured.data[0] == 0x5a)
        target_callback_valid = 1;
    return STATUS_SUCCESS;
}

static void target_fixture_unload(void *driver)
{
    (void)driver;
    if (target_registration) {
        IoUnregisterPlugPlayNotification(target_registration);
        target_registration = NULL;
    }
    if (target_file) {
        ObfDereferenceObject(target_file);
        target_file = NULL;
    }
    if (target_fdo) {
        IoDetachDevice(target_pdo);
        IoDeleteDevice(target_fdo);
        target_fdo = NULL;
    }
    if (target_pdo) {
        IoDeleteDevice(target_pdo);
        target_pdo = NULL;
    }
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    static const ULONG event_guid[4] = {
        0x85b03b7d, 0x7729c501, 0x619a4f22, 0x0e3176a4
    };
    struct driver_object_layout *driver = driver_object;
    struct target_device_custom_notification notification = {0};
    void *related = NULL;
    NTSTATUS status;

    (void)registry_path;
    (void)force_base_relocation;
    target_name = (struct unicode_string){
        sizeof(target_name_buffer) - sizeof(USHORT),
        sizeof(target_name_buffer), target_name_buffer
    };
    status = IoReportDetectedDevice(driver_object, 0, 0, 0x21, NULL, NULL,
                                    0, &target_pdo);
    if (status || !target_pdo)
        return status ? status : (NTSTATUS)0xc0010060L;
    status = IoCreateDevice(driver_object, 0, &target_name, 0x22, 0, 0,
                            &target_fdo);
    if (status || !target_fdo)
        goto fail;
    driver->major_function[0x1b] = target_dispatch;
    ((ULONG *)((UCHAR *)target_fdo + 0x30))[0] = 0x40;
    if (!IoAttachDeviceToDeviceStack(target_fdo, target_pdo)) {
        status = (NTSTATUS)0xc00000f1L;
        goto fail;
    }
    status = IoGetDeviceObjectPointer(&target_name, 0x80, &target_file,
                                      &related);
    if (status || !target_file || !related) {
        status = (NTSTATUS)0xc0016000L | (status & 0xfff);
        goto fail;
    }
    if (related != IoGetRelatedDeviceObject(target_file)) {
        status = (NTSTATUS)0xc0010061L;
        goto fail;
    }
    ObfReferenceObject(related);
    status = IoRegisterPlugPlayNotification(
        3, 0, target_file, driver_object, target_notification_callback,
        NULL, &target_registration);
    if (status || !target_registration) {
        status = (NTSTATUS)0xc0016200L | (status & 0xff);
        goto fail;
    }

    notification.version = 1;
    notification.size = sizeof(notification);
    for (ULONG index = 0; index < sizeof(event_guid); ++index)
        ((UCHAR *)notification.event)[index] = ((const UCHAR *)event_guid)[index];
    notification.file_object = target_file;
    notification.name_buffer_offset = -1;
    notification.data[0] = 0x5a;
    status = IoReportTargetDeviceChange(target_pdo, &notification);
    if (status || target_callback_count != 1 || !target_callback_valid) {
        status = (NTSTATUS)0xc0010063L | (status & 0xff);
        goto fail;
    }
    status = IoUnregisterPlugPlayNotification(target_registration);
    if (status) {
        status = (NTSTATUS)0xc0010064L | (status & 0xff);
        goto fail;
    }
    target_registration = NULL;
    status = IoReportTargetDeviceChange(target_pdo, &notification);
    if (status || target_callback_count != 1) {
        status = (NTSTATUS)0xc0010065L | (status & 0xff);
        goto fail;
    }
    IoDetachDevice(target_pdo);
    IoDeleteDevice(target_fdo);
    target_fdo = NULL;
    ObfDereferenceObject(target_file);
    target_file = NULL;
    ObfDereferenceObject(related);
    driver->major_function[0x1b] = target_dispatch;
    *(void **)((UCHAR *)driver_object + 0x68) = target_fixture_unload;
    return STATUS_SUCCESS;

fail:
    target_fixture_unload(driver_object);
    return status;
}
