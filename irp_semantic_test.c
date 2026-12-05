/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;
#define NULL ((void *)0)
typedef struct _DRIVER_OBJECT DRIVER_OBJECT;
typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    unsigned long Padding;
    unsigned short *Buffer;
} UNICODE_STRING;

typedef struct _IRP_HEADER {
    USHORT Type;
    USHORT Size;
    unsigned char Reserved[0x3e];
    UCHAR StackCount;
    UCHAR CurrentLocation;
    unsigned char Reserved2[0x74];
    void *CurrentStackLocation;
    unsigned char Reserved3[0x18];
} IRP_HEADER;

__declspec(dllimport) void *IoAllocateIrp(UCHAR StackSize,
                                          unsigned char ChargeQuota);
__declspec(dllimport) void IoFreeIrp(void *Irp);
__declspec(dllimport) void IoInitializeIrp(void *Irp, USHORT PacketSize,
                                           unsigned char StackSize);
__declspec(dllimport) void IoReuseIrp(void *Irp, NTSTATUS Status);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    DRIVER_OBJECT *driver, ULONG extension_size, UNICODE_STRING *name,
    ULONG type, ULONG characteristics, UCHAR exclusive, void **device);
__declspec(dllimport) void IoDeleteDevice(void *device);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *source, void *target);
__declspec(dllimport) NTSTATUS IoAttachDeviceToDeviceStackSafe(
    void *source, void *target, void **lower);
__declspec(dllimport) void IoDetachDevice(void *device);
__declspec(dllimport) void *IoGetAttachedDevice(void *device);
__declspec(dllimport) void *IoGetAttachedDeviceReference(void *device);
__declspec(dllimport) void *IoGetLowerDeviceObject(void *device);
__declspec(dllimport) void *IoGetDeviceAttachmentBaseRef(void *device);
__declspec(dllimport) void *IoGetRelatedDeviceObject(void *file);
__declspec(dllimport) NTSTATUS IoGetDeviceObjectPointer(
    UNICODE_STRING *name, ULONG desired_access, void **file, void **device);
__declspec(dllimport) void IofCompleteRequest(void *irp, UCHAR priority_boost);
NTSTATUS DriverEntry(DRIVER_OBJECT *DriverObject,
                     UNICODE_STRING *RegistryPath);

__declspec(dllimport) long long ObfDereferenceObject(void *object);
__declspec(dllimport) void *ObGetObjectType(void *object);
__declspec(dllimport) void *IoFileObjectType;
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR level);

static void *volatile force_base_relocation =
    (void *)&force_base_relocation;

static NTSTATUS open_dispatch(void *device, void *irp)
{
    void *file = *(void **)((unsigned char *)irp + 0xc0);
    void *stack_file = *(void **)((unsigned char *)irp +
                                  0xd0 + 0x30);

    if (!device || !file || file != stack_file)
        return (NTSTATUS)0xc0010090;
    *(NTSTATUS *)((unsigned char *)irp + 0x30) = 0;
    IofCompleteRequest(irp, 0);
    return 0;
}

static NTSTATUS test_file_open(DRIVER_OBJECT *driver)
{
    static unsigned short name_buffer[] = {
        92, 'D','e','v','i','c','e',92,
        'W','h','i','s','k','y','S','e','m','a','n','t','i','c', 0
    };
    UNICODE_STRING name = {
        sizeof(name_buffer) - sizeof(USHORT), sizeof(name_buffer), 0,
        name_buffer
    };
    void *device = NULL;
    void *file = NULL;
    void *related = NULL;
    void **major = (void **)((unsigned char *)driver + 0x70);
    void *previous_dispatch = *major;
    NTSTATUS status;

    status = IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device);
    if (status || !device)
        return (NTSTATUS)0xc0010091;
    *(ULONG *)((unsigned char *)device + 0x30) &= ~0x80UL;
    major[0] = open_dispatch;
    major[2] = open_dispatch;
    major[0x12] = open_dispatch;
    status = IoGetDeviceObjectPointer(&name, 0x80, &file, &related);
    if (status || !file || related != device ||
        *(USHORT *)file != 5 || *(USHORT *)((unsigned char *)file + 2) != 0xd8 ||
        ObGetObjectType(file) != IoFileObjectType) {
        if (file)
            ObfDereferenceObject(file);
        IoDeleteDevice(device);
        return (NTSTATUS)0xc0010092;
    }
    if (ObfDereferenceObject(file) != 0) {
        IoDeleteDevice(device);
        return (NTSTATUS)0xc0010093;
    }
    /* This is the final FILE_OBJECT release. */
    if (*(ULONG *)((unsigned char *)device + 4) != 0x1)
        return (NTSTATUS)0xc0010094;
    *major = previous_dispatch;
    IoDeleteDevice(device);
    return 0;
}

static unsigned int fast_detach_calls;
static void *fast_detach_source;
static void *fast_detach_target;

static void fast_detach_device(void *source, void *target)
{
    fast_detach_source = source;
    fast_detach_target = target;
    fast_detach_calls++;
    IoDetachDevice(target);
}

static const struct {
    ULONG size;
    unsigned char reserved[0x68 - sizeof(ULONG)];
    void (*detach)(void *, void *);
} fast_detach_table = { sizeof(fast_detach_table), { 0 }, fast_detach_device };

static NTSTATUS test_fast_detach(DRIVER_OBJECT *driver)
{
    const void **fast_io = (const void **)((unsigned char *)driver + 0x50);
    const void *previous_fast_io = *fast_io;
    void *previous_device;
    unsigned char *lower, *upper;
    void *lower_reference;
    NTSTATUS status = 0;

    if (IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&lower) < 0 ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&upper) < 0)
        return (NTSTATUS)0xc0010078;
    previous_device = *(void **)(lower + 0x10);
    *(ULONG *)(lower + 0x30) &= ~0x80ul;
    if (IoAttachDeviceToDeviceStack(upper, lower) != lower)
        return (NTSTATUS)0xc0010079;
    lower_reference = IoGetDeviceAttachmentBaseRef(upper);
    if (lower_reference != lower)
        return (NTSTATUS)0xc001007a;

    *fast_io = &fast_detach_table;
    IoDeleteDevice(lower);
    *fast_io = previous_fast_io;
    if (fast_detach_calls != 1)
        status = (NTSTATUS)0xc001007b;
    else if (fast_detach_source != upper)
        status = (NTSTATUS)0xc0010089;
    else if (fast_detach_target != lower)
        status = (NTSTATUS)0xc001008a;
    else if (*(void **)(lower + 0x18))
        status = (NTSTATUS)0xc001008b;
    else if (*(void **)(upper + 0x10) != previous_device)
        status = (NTSTATUS)0xc001008c;
    else if (*(ULONG *)(lower + 4))
        status = (NTSTATUS)0xc001008d;
    IoDeleteDevice(upper);
    if (ObfDereferenceObject(lower_reference))
        status = (NTSTATUS)0xc001007c;
    return status;
}

struct related_device_vpb {
    USHORT type;
    USHORT size;
    USHORT flags;
    USHORT volume_label_length;
    void *volume_device;
    unsigned char reserved[0x60 - 0x10];
};

struct related_device_file_extension {
    unsigned char reserved[0x10];
    void **top_device_hint;
};

struct related_device_file {
    USHORT type;
    USHORT size;
    ULONG reserved;
    void *device;
    struct related_device_vpb *vpb;
    unsigned char reserved18[0x50 - 0x18];
    ULONG flags;
    unsigned char reserved54[0xd0 - 0x54];
    struct related_device_file_extension *extension;
};

_Static_assert(sizeof(struct related_device_file) == 0xd8, "FILE_OBJECT size");
_Static_assert(__builtin_offsetof(struct related_device_file, flags) == 0x50,
               "FILE_OBJECT.Flags offset");
_Static_assert(__builtin_offsetof(struct related_device_file, extension) == 0xd0,
               "FILE_OBJECT.FileObjectExtension offset");
_Static_assert(__builtin_offsetof(struct related_device_file_extension, top_device_hint) == 0x10,
               "FILE_OBJECT_EXTENSION top-device hint offset");
_Static_assert(__builtin_offsetof(struct related_device_vpb, volume_device) == 8,
               "VPB.DeviceObject offset");

static NTSTATUS test_related_device(DRIVER_OBJECT *driver, unsigned char *base,
                                    void *middle, void *top)
{
    const ULONG direct_device_open = 0x800;
    struct related_device_vpb **device_vpb = (void *)(base + 0x38);
    struct related_device_vpb *previous_vpb = *device_vpb;
    struct related_device_vpb base_vpb, file_vpb;
    struct related_device_file_extension extension;
    struct related_device_file file;
    void *unrelated, *hint;
    NTSTATUS status;

    if (IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &unrelated) < 0)
        return (NTSTATUS)0xc001007d;
    file.type = 5;
    file.size = sizeof(file);
    file.device = base;
    file.vpb = 0;
    file.flags = 0;
    file.extension = 0;
    status = (NTSTATUS)0xc001007e;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;

    base_vpb.type = 0xa;
    base_vpb.size = sizeof(base_vpb);
    base_vpb.volume_device = unrelated;
    *device_vpb = &base_vpb;
    status = (NTSTATUS)0xc001007f;
    if (IoGetRelatedDeviceObject(&file) != unrelated)
        goto out;

    file_vpb.type = 0xa;
    file_vpb.size = sizeof(file_vpb);
    file_vpb.volume_device = middle;
    file.vpb = &file_vpb;
    status = (NTSTATUS)0xc0010080;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;
    file_vpb.volume_device = 0;
    status = (NTSTATUS)0xc0010081;
    if (IoGetRelatedDeviceObject(&file) != unrelated)
        goto out;

    file.flags = direct_device_open;
    status = (NTSTATUS)0xc0010082;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;
    file_vpb.volume_device = unrelated;
    status = (NTSTATUS)0xc0010083;
    if (IoGetRelatedDeviceObject(&file) != unrelated)
        goto out;

    file.vpb = 0;
    file.extension = &extension;
    extension.top_device_hint = &hint;
    hint = middle;
    status = (NTSTATUS)0xc0010084;
    if (IoGetRelatedDeviceObject(&file) != middle)
        goto out;
    hint = unrelated;
    status = (NTSTATUS)0xc0010085;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;
    file_vpb.volume_device = middle;
    file.vpb = &file_vpb;
    hint = base;
    status = (NTSTATUS)0xc0010086;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;
    hint = middle;
    status = (NTSTATUS)0xc0010087;
    if (IoGetRelatedDeviceObject(&file) != middle)
        goto out;
    status = 0;
out:
    *device_vpb = previous_vpb;
    IoDeleteDevice(unrelated);
    return status;
}

static NTSTATUS test_device_stack(DRIVER_OBJECT *driver)
{
    unsigned char *base, *middle, *top;
    void *lower, *referenced_top, *referenced_lower, *referenced_base;
    UCHAR previous_irql;
    NTSTATUS status;

    if (IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&base) < 0 ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&middle) < 0 ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&top) < 0)
        return (NTSTATUS)0xc0010070;
    lower = top;
    if (IoAttachDeviceToDeviceStackSafe(middle, base, &lower) !=
        (NTSTATUS)0xc000000e || lower || *(void **)(base + 0x18))
        return (NTSTATUS)0xc0010071;

    *(ULONG *)(base + 0x30) &= ~0x80ul;
    *(ULONG *)(base + 0x98) = 0x1ff;
    *(USHORT *)(base + 0x130) = 0x200;
    if (IoAttachDeviceToDeviceStackSafe(middle, base, &lower) || lower != base ||
        *(void **)(base + 0x18) != middle || middle[0x4c] != 2 ||
        *(ULONG *)(middle + 0x98) != 0x1ff ||
        *(USHORT *)(middle + 0x130) != 0x200 ||
        *(USHORT *)(base + 0x132) != 1)
        return (NTSTATUS)0xc0010072;

    *(ULONG *)(middle + 0x30) &= ~0x80ul;
    if (IoAttachDeviceToDeviceStack(top, base) != middle || top[0x4c] != 3 ||
        IoGetAttachedDevice(base) != top)
        return (NTSTATUS)0xc0010073;
    status = test_related_device(driver, base, middle, top);
    if (status)
        return status;
    previous_irql = KeRaiseIrqlToDpcLevel();
    referenced_top = IoGetAttachedDeviceReference(base);
    referenced_lower = IoGetLowerDeviceObject(top);
    referenced_base = IoGetDeviceAttachmentBaseRef(top);
    KeLowerIrql(previous_irql);
    if (referenced_top != top || referenced_lower != middle || referenced_base != base ||
        *(ULONG *)(base + 4) || *(ULONG *)(middle + 4) || *(ULONG *)(top + 4))
        return (NTSTATUS)0xc0010074;

    IoDeleteDevice(base);
    if (*(void **)(base + 0x18) != middle)
        return (NTSTATUS)0xc001008e;
    if (*(void **)(middle + 0x10) != base)
        return (NTSTATUS)0xc001008f;
    IoDetachDevice(middle);
    IoDetachDevice(base);
    if (*(void **)(base + 0x18))
        return (NTSTATUS)0xc0010076;
    if (*(void **)(middle + 0x18))
        return (NTSTATUS)0xc001007d;
    if (IoGetLowerDeviceObject(middle))
        return (NTSTATUS)0xc001007f;
    if (*(USHORT *)referenced_base != 3 || *(USHORT *)referenced_top != 3)
        return (NTSTATUS)0xc0010088;
    IoDeleteDevice(top);
    IoDeleteDevice(middle);
    if (ObfDereferenceObject(referenced_top) || ObfDereferenceObject(referenced_lower) ||
        ObfDereferenceObject(referenced_base))
        return (NTSTATUS)0xc0010077;
    return test_fast_detach(driver);
}

NTSTATUS DriverEntry(DRIVER_OBJECT *DriverObject, UNICODE_STRING *RegistryPath)
{
    IRP_HEADER *irp;
    unsigned char external_irp[0xd0 + 2 * 0x48] __attribute__((aligned(16)));
    unsigned char padded_irp[0xd0 + 2 * 0x48 + 16]
        __attribute__((aligned(16)));
    IRP_HEADER *initialized = (IRP_HEADER *)external_irp;

    (void)RegistryPath;
    if (!force_base_relocation)
        return (NTSTATUS)0xc0000004;
    {
        NTSTATUS status = test_file_open(DriverObject);

        if (status)
            return status;
    }
    if (IoAllocateIrp(0, 0) != 0)
        return (NTSTATUS)0xc000000d;
    irp = IoAllocateIrp(2, 0);
    if (!irp || irp->Type != 6 || irp->StackCount != 2 ||
        irp->CurrentLocation != 3 ||
        irp->CurrentStackLocation != (void *)((unsigned char *)irp + irp->Size))
        return (NTSTATUS)0xc0000001;
    *((unsigned char *)irp + 0x47) = 0x7f;
    *(USHORT *)((unsigned char *)irp + 4) = 0x1234;
    IoReuseIrp(irp, 0x81234567);
    if (irp->Type != 6 || irp->StackCount != 2 ||
        irp->CurrentLocation != 3 ||
        *(ULONG *)((unsigned char *)irp + 0x30) != 0x81234567 ||
        *((unsigned char *)irp + 0x47) != 0x6d ||
        *(USHORT *)((unsigned char *)irp + 4) != 0x1234)
        return (NTSTATUS)0xc0000002;
    IoFreeIrp(irp);

    IoInitializeIrp(external_irp, sizeof(external_irp), 2);
    if (initialized->Type != 6 || initialized->Size != sizeof(external_irp) ||
        initialized->StackCount != 2 || initialized->CurrentLocation != 3 ||
        initialized->CurrentStackLocation !=
            (void *)(external_irp + sizeof(external_irp)))
        return (NTSTATUS)0xc0000003;
    IoReuseIrp(external_irp, 0x81234568);
    if (initialized->Type != 6 || initialized->Size != sizeof(external_irp) ||
        initialized->StackCount != 2 || initialized->CurrentLocation != 3 ||
        *(ULONG *)(external_irp + 0x30) != 0x81234568)
        return (NTSTATUS)0xc0000004;
    initialized = (IRP_HEADER *)padded_irp;
    IoInitializeIrp(padded_irp, sizeof(padded_irp), 2);
    if (initialized->Size != sizeof(padded_irp) ||
        initialized->CurrentStackLocation != padded_irp + sizeof(external_irp))
        return (NTSTATUS)0xc0010060;
    padded_irp[0x47] = 0x7f;
    *(USHORT *)(padded_irp + 4) = 0x5678;
    IoReuseIrp(padded_irp, 0x81234569);
    if (initialized->CurrentStackLocation != padded_irp + sizeof(external_irp) ||
        padded_irp[0x47] != 0x6d || *(USHORT *)(padded_irp + 4) != 0x5678 ||
        *(ULONG *)(padded_irp + 0x30) != 0x81234569)
        return (NTSTATUS)0xc0010061;
    return test_device_stack(DriverObject);
}
