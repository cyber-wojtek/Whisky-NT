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
__declspec(dllimport) NTSTATUS IoCreateSymbolicLink(
    UNICODE_STRING *name, UNICODE_STRING *target);
__declspec(dllimport) NTSTATUS IoDeleteSymbolicLink(UNICODE_STRING *name);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *source, void *target);
__declspec(dllimport) NTSTATUS IoAttachDeviceToDeviceStackSafe(
    void *source, void *target, void **lower);
__declspec(dllimport) void IoDetachDevice(void *device);
__declspec(dllimport) void *IoGetAttachedDevice(void *device);
__declspec(dllimport) void *IoGetAttachedDeviceReference(void *device);
__declspec(dllimport) void *IoGetLowerDeviceObject(void *device);
__declspec(dllimport) void *IoGetDeviceAttachmentBaseRef(void *device);
__declspec(dllimport) void *IoGetRelatedDeviceObject(void *file);
__declspec(dllimport) UCHAR IoIsFileOriginRemote(const void *file);
__declspec(dllimport) NTSTATUS IoSetFileOrigin(void *file, UCHAR remote);
__declspec(dllimport) NTSTATUS IoGetDeviceObjectPointer(
    UNICODE_STRING *name, ULONG desired_access, void **file, void **device);
__declspec(dllimport) void *IoGetInitiatorProcess(void *file);
__declspec(dllimport) NTSTATUS IoReplaceFileObjectName(
    void *file, const USHORT *name, USHORT name_length);
__declspec(dllimport) void *PsGetCurrentProcess(void);
struct object_attributes {
    ULONG length;
    void *root;
    UNICODE_STRING *name;
    ULONG attributes;
    void *security;
    void *quality_of_service;
};
__declspec(dllimport) NTSTATUS ZwCreateFile(
    void **handle, ULONG access, const struct object_attributes *attributes,
    unsigned long long *iosb, const long long *allocation_size,
    ULONG file_attributes, ULONG share, ULONG disposition, ULONG options,
    const void *ea, ULONG ea_length);
__declspec(dllimport) NTSTATUS ZwClose(void *handle);
__declspec(dllimport) void *IoAllocateWorkItem(void *device);
__declspec(dllimport) void IoFreeWorkItem(void *work);
__declspec(dllimport) void IoQueueWorkItem(
    void *work, void (*routine)(void *, void *), ULONG queue, void *context);
__declspec(dllimport) void IofCompleteRequest(void *irp, UCHAR priority_boost);
NTSTATUS DriverEntry(DRIVER_OBJECT *DriverObject,
                     UNICODE_STRING *RegistryPath);

__declspec(dllimport) long long ObfDereferenceObject(void *object);
__declspec(dllimport) void *ObGetObjectType(void *object);
__declspec(dllimport) void *IoFileObjectType;
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR level);
__declspec(dllimport) void KeEnterGuardedRegion(void);
__declspec(dllimport) void KeLeaveGuardedRegion(void);
__declspec(dllimport) void KeInitializeEvent(void *event, ULONG type, UCHAR state);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *object, ULONG reason, UCHAR mode, UCHAR alertable,
    long long *timeout);

static void *volatile force_base_relocation =
    (void *)&force_base_relocation;

static void unload(DRIVER_OBJECT *driver)
{
    (void)driver;
}

static UNICODE_STRING expected_file_name;
static NTSTATUS expected_create_status;
static unsigned int create_calls;
static unsigned int cleanup_calls;
static volatile unsigned int close_calls;

static NTSTATUS open_dispatch(void *device, void *irp)
{
    unsigned char *stack = *(unsigned char **)((unsigned char *)irp + 0xb8);
    void *file = *(void **)((unsigned char *)irp + 0xc0);
    NTSTATUS status = 0;

    if (!device || !file || file != *(void **)(stack + 0x30)) {
        status = (NTSTATUS)0xc0010090;
    } else if (stack[0] == 0) {
        UNICODE_STRING *actual = (UNICODE_STRING *)((unsigned char *)file + 0x58);
        USHORT index;

        ++create_calls;
        if (actual->Length != expected_file_name.Length ||
            actual->MaximumLength != expected_file_name.MaximumLength ||
            (actual->Length && !actual->Buffer) ||
            (!actual->Length && actual->Buffer)) {
            status = (NTSTATUS)0xc0010095;
        } else {
            for (index = 0; index < actual->Length / sizeof(USHORT); ++index) {
                if (actual->Buffer[index] != expected_file_name.Buffer[index]) {
                    status = (NTSTATUS)0xc0010096;
                    break;
                }
            }
        }
        if (!status)
            status = expected_create_status;
    }
    if (stack[0] == 0x12)
        ++cleanup_calls;
    if (stack[0] == 2)
        ++close_calls;
    *(NTSTATUS *)((unsigned char *)irp + 0x30) = status;
    IofCompleteRequest(irp, 0);
    return status;
}

static NTSTATUS test_file_open(DRIVER_OBJECT *driver)
{
    static unsigned short name_buffer[] = L"\\Device\\WhiskySemantic";
    static unsigned short alias_buffer[] = L"\\Device\\WhiskyOpenLink";
    static unsigned short suffix[] = L"\\child\\leaf";
    static unsigned short joined[] = L"\\child\\leaf\\x";
    unsigned short full_buffer[160];
    UNICODE_STRING name = {
        sizeof(name_buffer) - sizeof(USHORT), sizeof(name_buffer), 0, name_buffer
    };
    UNICODE_STRING alias = {
        sizeof(alias_buffer) - sizeof(USHORT), sizeof(alias_buffer), 0, alias_buffer
    };
    UNICODE_STRING full = {0, sizeof(full_buffer), 0, full_buffer};
    void *device = NULL;
    void *file = NULL;
    void *related = NULL;
    void **major = (void **)((unsigned char *)driver + 0x70);
    void *previous_dispatch = major[0];
    void *previous_close = major[2];
    void *previous_cleanup = major[0x12];
    UCHAR link_created = 0;
    NTSTATUS result = 0;
    NTSTATUS status;
    USHORT index;
    unsigned int variant;

    status = IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device);
    if (status || !device) {
        result = (NTSTATUS)0xc0010091;
        goto cleanup;
    }
    if (IoGetInitiatorProcess(NULL)) {
        result = (NTSTATUS)0xc00100b0;
        goto cleanup;
    }
    if (*(ULONG *)((unsigned char *)device + 4) != 0) {
        result = (NTSTATUS)0xc0010094;
        goto cleanup;
    }
    *(ULONG *)((unsigned char *)device + 0x30) &= ~0x80UL;
    major[0] = open_dispatch;
    major[2] = open_dispatch;
    major[0x12] = open_dispatch;
    for (index = 0; index < name.Length / sizeof(USHORT); ++index)
        full_buffer[index] = name.Buffer[index];
    for (index = 0; index < sizeof(suffix) / sizeof(USHORT) - 1; ++index)
        full_buffer[name.Length / sizeof(USHORT) + index] = suffix[index];
    full.Length = name.Length + sizeof(suffix) - sizeof(USHORT);
    status = IoCreateSymbolicLink(&alias, &full);
    if (status) {
        result = (NTSTATUS)0xc0010097;
        goto cleanup;
    }
    link_created = 1;
    /* Include deferred final release while DriverEntry is still executing. */
    for (variant = 0; variant < 14; ++variant) {
        UNICODE_STRING *open_name = &full;
        unsigned int previous_calls = create_calls;
        unsigned int previous_cleanup_calls = cleanup_calls;
        unsigned int previous_close_calls = close_calls;
        USHORT suffix_length = sizeof(suffix) - sizeof(USHORT);

        expected_create_status = 0;
        expected_file_name.Buffer = suffix;
        if (variant == 0 || variant == 5 || variant >= 12) {
            open_name = &name;
            suffix_length = 0;
            if (variant == 5)
                expected_create_status = (NTSTATUS)0xc0000022;
        } else if (variant == 2) {
            open_name = &alias;
        } else if (variant == 3) {
            suffix_length = sizeof(USHORT);
        } else if (variant == 4) {
            for (index = 0; index < alias.Length / sizeof(USHORT); ++index)
                full_buffer[index] = alias.Buffer[index];
            full_buffer[index] = 92;
            full_buffer[index + 1] = 'x';
            full.Length = alias.Length + 2 * sizeof(USHORT);
            expected_file_name.Buffer = joined;
            suffix_length = sizeof(joined) - sizeof(USHORT);
        } else if (variant >= 6) {
            static const USHORT lengths[] = {0x36, 0x38, 0x76, 0x78, 0xf6, 0xf8};
            suffix_length = lengths[variant - 6];
            expected_file_name.Buffer = full_buffer + name.Length / sizeof(USHORT);
        }
        if (open_name == &full && variant != 4) {
            for (index = 0; index < name.Length / sizeof(USHORT); ++index)
                full_buffer[index] = name.Buffer[index];
            for (index = 0; index < suffix_length / sizeof(USHORT); ++index)
                full_buffer[name.Length / sizeof(USHORT) + index] =
                    variant >= 6 ? (index ? 'a' : 92) : suffix[index];
            full.Length = name.Length + suffix_length;
        }
        expected_file_name.Length = suffix_length;
        expected_file_name.MaximumLength = suffix_length == 0 ? 0 :
            suffix_length < 0x38 ? 0x38 : suffix_length < 0x78 ? 0x78 :
            suffix_length < 0xf8 ? 0xf8 : suffix_length;
        file = NULL;
        related = NULL;
        status = IoGetDeviceObjectPointer(open_name, 0x80, &file, &related);
        if (status != expected_create_status ||
            create_calls != previous_calls + 1 ||
            (!status && (!file || related != device)) ||
            (status && (file || related))) {
            result = (NTSTATUS)(0xc00100a0 + variant);
            goto cleanup;
        }
        if (cleanup_calls != previous_cleanup_calls + !status) {
            result = (NTSTATUS)0xc001009e;
            goto cleanup;
        }
        if (*(ULONG *)((unsigned char *)device + 4) != (status ? 0 : 1)) {
            result = (NTSTATUS)0xc0010094;
            goto cleanup;
        }
        if (file) {
            UCHAR previous_irql = 0;
            void *initiator;

            if (variant == 0) {
                static const USHORT short_name[] = u"\\Device\\NewName";
                USHORT long_name[40];
                UNICODE_STRING *file_name =
                    (UNICODE_STRING *)((unsigned char *)file + 0x58);

                if (IoReplaceFileObjectName(file, short_name,
                        sizeof(short_name) - sizeof(USHORT)) ||
                    file_name->Length != sizeof(short_name) - sizeof(USHORT) ||
                    file_name->MaximumLength != 0x38) {
                    result = (NTSTATUS)0xc00100b1;
                    goto cleanup;
                }
                for (index = 0; index < sizeof(long_name) / sizeof(long_name[0]);
                     ++index)
                    long_name[index] = 'x';
                if (IoReplaceFileObjectName(file, long_name,
                        sizeof(long_name)) ||
                    file_name->Length != sizeof(long_name) ||
                    file_name->MaximumLength != 0x78 ||
                    file_name->Buffer[0] != 'x' || file_name->Buffer[39] != 'x') {
                    result = (NTSTATUS)0xc00100b2;
                    goto cleanup;
                }
            }
            initiator = IoGetInitiatorProcess(file);

            if (*(USHORT *)file != 5 ||
                *(USHORT *)((unsigned char *)file + 2) != 0xd8 ||
                ObGetObjectType(file) != IoFileObjectType ||
                !initiator || initiator != PsGetCurrentProcess()) {
                result = (NTSTATUS)0xc0010092;
                goto cleanup;
            }
            ObfDereferenceObject(initiator);
            if (variant == 12)
                previous_irql = KeRaiseIrqlToDpcLevel();
            if (variant == 13)
                KeEnterGuardedRegion();
            status = ObfDereferenceObject(file);
            file = NULL;
            if (variant == 12)
                KeLowerIrql(previous_irql);
            if (variant == 13)
                KeLeaveGuardedRegion();
            if (status) {
                result = (NTSTATUS)0xc0010093;
                goto cleanup;
            }
        }
        if (variant >= 12) {
            unsigned int attempt;
            long long interval = -10000; /* One millisecond. */
            unsigned long long event[3];

            KeInitializeEvent(event, 0, 0);
            for (attempt = 0; attempt < 2000; ++attempt) {
                if (close_calls == previous_close_calls + 1 &&
                    !*(volatile ULONG *)((unsigned char *)device + 4))
                    break;
                KeWaitForSingleObject(event, 0, 0, 0, &interval);
            }
        }
        if (close_calls != previous_close_calls + !expected_create_status) {
            result = (NTSTATUS)0xc001009f;
            goto cleanup;
        }
        if (*(ULONG *)((unsigned char *)device + 4) != 0) {
            result = (NTSTATUS)0xc0010094;
            goto cleanup;
        }
    }
cleanup:
    if (file)
        ObfDereferenceObject(file);
    if (link_created && IoDeleteSymbolicLink(&alias) && !result)
        result = (NTSTATUS)0xc001009d;
    major[0] = previous_dispatch;
    major[2] = previous_close;
    major[0x12] = previous_cleanup;
    if (device)
        IoDeleteDevice(device);
    expected_create_status = 0;
    expected_file_name.Length = 0;
    expected_file_name.MaximumLength = 0;
    return result;
}

static const unsigned char create_ea[] = {
    12, 0, 0, 0, 0, 1, 1, 0, 'A', 0, 0x56, 0,
    0, 0, 0, 0, 0, 1, 1, 0, 'B', 0, 0x57,
};
static const long long create_allocation_size = 0x123456789LL;
static unsigned int create_disposition;
static unsigned int create_dispatch_calls, create_cleanup_calls;
static volatile unsigned int create_close_calls;
static NTSTATUS create_dispatch_status;
static void *create_work_item;

static void complete_create(void *irp, NTSTATUS status)
{
    *(NTSTATUS *)((unsigned char *)irp + 0x30) = status;
    *(unsigned long long *)((unsigned char *)irp + 0x38) = status ? 0 : 2;
    IofCompleteRequest(irp, 0);
}

static void create_work(void *device, void *irp)
{
    (void)device;
    IoFreeWorkItem(create_work_item);
    complete_create(irp, 0);
}

static NTSTATUS create_file_dispatch(void *device, void *irp)
{
    unsigned char *body = irp;
    unsigned char *stack = *(unsigned char **)(body + 0xb8);
    const unsigned char *payload = *(const unsigned char **)(body + 0x18);
    const unsigned char *security = *(const unsigned char **)(stack + 8);
    NTSTATUS status = create_dispatch_status;

    if (stack[0] == 0x12) {
        ++create_cleanup_calls;
    } else if (stack[0] == 2) {
        ++create_close_calls;
    } else {
        ++create_dispatch_calls;
        if (stack[0] || !security || *(const ULONG *)(security + 0x10) != 0x100080 ||
            *(const ULONG *)(security + 0x14) != 0x20 ||
            *(ULONG *)(stack + 0x10) != ((create_disposition << 24) | 0x20) ||
            *(USHORT *)(stack + 0x18) != 0x80 || *(USHORT *)(stack + 0x1a) != 3 ||
            *(ULONG *)(stack + 0x20) != sizeof(create_ea) ||
            *(long long *)(body + 0x58) != create_allocation_size ||
            body[0x40] || !payload || payload == create_ea)
            status = (NTSTATUS)0xc00100d1;
        if (status != (NTSTATUS)0xc00100d1)
            for (unsigned int index = 0; index < sizeof(create_ea); ++index)
                if (payload[index] != create_ea[index])
                    status = (NTSTATUS)0xc00100d2;
        if (!status && create_disposition == 3) {
            create_work_item = IoAllocateWorkItem(device);
            if (create_work_item) {
                stack[3] |= 1; /* IoMarkIrpPending */
                IoQueueWorkItem(create_work_item, create_work, 0, irp);
                return 0x103;
            }
            status = (NTSTATUS)0xc00100d3;
        }
    }
    complete_create(irp, status);
    return status;
}

static NTSTATUS test_zw_create_file(DRIVER_OBJECT *driver)
{
    static unsigned short name_buffer[] = L"\\Device\\WhiskyCreateSemantic";
    UNICODE_STRING name = {
        sizeof(name_buffer) - sizeof(USHORT), sizeof(name_buffer), 0, name_buffer
    };
    const struct object_attributes attributes = {sizeof(attributes), NULL, &name, 0x240};
    unsigned long long iosb[2], event[3];
    long long interval = -10000;
    unsigned char malformed[sizeof(create_ea)];
    void **major = (void **)((unsigned char *)driver + 0x70);
    void *previous_create = major[0], *previous_close = major[2];
    void *previous_cleanup = major[0x12];
    void *device = NULL, *handle = NULL;
    NTSTATUS result = 0, status;

    status = IoCreateDevice(driver, 0, &name, 0x22, 0, 0, &device);
    if (status)
        return status;
    *(ULONG *)((unsigned char *)device + 0x30) &= ~0x80UL;
    major[0] = major[2] = major[0x12] = create_file_dispatch;
    KeInitializeEvent(event, 0, 0);
    for (create_disposition = 0; create_disposition <= 5; ++create_disposition) {
        iosb[0] = iosb[1] = ~0ULL;
        status = ZwCreateFile(&handle, 0x100080, &attributes, iosb,
            &create_allocation_size, 0x80, 3, create_disposition, 0x20,
            create_ea, sizeof(create_ea));
        if (status || (long long)handle >= 0 || iosb[0] || iosb[1] != 2) {
            result = status ? status : (NTSTATUS)(0xc00100e0 + create_disposition);
            goto out;
        }
        status = ZwClose(handle);
        handle = NULL;
        if (status) {
            result = status;
            goto out;
        }
    }
    for (unsigned int index = 0; index < sizeof(malformed); ++index)
        malformed[index] = create_ea[index];
    malformed[21] = 1;
    status = ZwCreateFile(&handle, 0x100080, &attributes, iosb,
        &create_allocation_size, 0x80, 3, 1, 0x20, malformed, sizeof(malformed));
    if (status != (NTSTATUS)0x80000014 || handle || iosb[0] != 0x80000014 ||
        iosb[1] != 12 || create_dispatch_calls != 6) {
        result = (NTSTATUS)0xc00100e6;
        goto out;
    }
    create_disposition = 1;
    create_dispatch_status = (NTSTATUS)0xc0000022;
    status = ZwCreateFile(&handle, 0x100080, &attributes, iosb,
        &create_allocation_size, 0x80, 3, 1, 0x20, create_ea, sizeof(create_ea));
    create_dispatch_status = 0;
    if (status != (NTSTATUS)0xc0000022 || handle || create_dispatch_calls != 7) {
        result = (NTSTATUS)0xc00100e7;
        goto out;
    }
    status = ZwCreateFile((void **)1, 0x100080, &attributes, iosb,
        &create_allocation_size, 0x80, 3, 1, 0x20, create_ea, sizeof(create_ea));
    if (status != (NTSTATUS)0xc0000005 || create_dispatch_calls != 8 ||
        create_cleanup_calls != 7)
        result = (NTSTATUS)0xc00100e8;
out:
    if (handle)
        ZwClose(handle);
    for (unsigned int attempt = 0; attempt < 2000 && create_close_calls < create_cleanup_calls;
         ++attempt)
        KeWaitForSingleObject(event, 0, 0, 0, &interval);
    if (!result && create_close_calls != 7)
        result = (NTSTATUS)0xc00100e9;
    major[0] = previous_create;
    major[2] = previous_close;
    major[0x12] = previous_cleanup;
    IoDeleteDevice(device);
    return result;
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
    void *anchor = 0;
    unsigned char *lower = 0, *upper = 0;
    void *lower_reference = 0;
    NTSTATUS status = 0;

    /* Older delete-pending devices may leave the driver list asynchronously.
     * Keep the predecessor in this test alive across the fast detach. */
    if (IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &anchor) < 0 ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&lower) < 0 ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, (void **)&upper) < 0) {
        status = (NTSTATUS)0xc0010078;
        goto done;
    }
    *(ULONG *)(lower + 0x30) &= ~0x80ul;
    if (IoAttachDeviceToDeviceStack(upper, lower) != lower) {
        status = (NTSTATUS)0xc0010079;
        goto done;
    }
    lower_reference = IoGetDeviceAttachmentBaseRef(upper);
    if (lower_reference != lower) {
        IoDetachDevice(lower);
        status = (NTSTATUS)0xc001007a;
        goto done;
    }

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
    else if (*(void **)(upper + 0x10) != anchor)
        status = (NTSTATUS)0xc001008c;
    else if (*(ULONG *)(lower + 4))
        status = (NTSTATUS)0xc001008d;
    if (*(void **)(lower + 0x18))
        IoDetachDevice(lower);
    lower = 0;
done:
    if (upper)
        IoDeleteDevice(upper);
    if (lower)
        IoDeleteDevice(lower);
    if (anchor)
        IoDeleteDevice(anchor);
    if (lower_reference && ObfDereferenceObject(lower_reference) && !status)
        return (NTSTATUS)0xc001007c;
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

struct related_device_open_extension {
    void *top_device_hint;
    void *initiator_process;
    void *auxiliary_list;
    void *auxiliary_context;
};

struct related_device_file_extension {
    ULONG flags;
    ULONG padding;
    union {
        void *extensions[9];
        struct {
            void *slot0;
            struct related_device_open_extension *open;
        };
    };
    ULONG io_priority_hint;
    ULONG trailing_padding;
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
_Static_assert(__builtin_offsetof(struct related_device_file_extension, open) == 0x10,
               "FILE_OBJECT_EXTENSION open slot offset");
_Static_assert(sizeof(struct related_device_file_extension) == 0x58,
               "FILE_OBJECT_EXTENSION size");
_Static_assert(__builtin_offsetof(struct related_device_vpb, volume_device) == 8,
               "VPB.DeviceObject offset");

static NTSTATUS test_related_device(DRIVER_OBJECT *driver, unsigned char *base,
                                    void *middle, void *top)
{
    const ULONG direct_device_open = 0x800;
    const ULONG remote_origin = 0x01000000;
    const NTSTATUS invalid_parameter_mix = (NTSTATUS)0xc0000030U;
    struct related_device_vpb **device_vpb = (void *)(base + 0x38);
    struct related_device_vpb *previous_vpb = *device_vpb;
    struct related_device_vpb base_vpb, file_vpb;
    struct related_device_file_extension extension;
    struct related_device_open_extension open_extension;
    struct related_device_file file;
    void *unrelated;
    NTSTATUS status;

    if (IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &unrelated) < 0)
        return (NTSTATUS)0xc001007d;
    file.type = 5;
    file.size = sizeof(file);
    file.device = base;
    file.vpb = 0;
    file.extension = 0;
    file.flags = direct_device_open;
    status = (NTSTATUS)0xc0010089;
    if (IoIsFileOriginRemote(&file) ||
        IoSetFileOrigin(&file, 0) != invalid_parameter_mix ||
        IoSetFileOrigin(&file, 2) ||
        !IoIsFileOriginRemote(&file) ||
        file.flags != (direct_device_open | remote_origin) ||
        IoSetFileOrigin(&file, 1) != invalid_parameter_mix ||
        IoSetFileOrigin(&file, 0) ||
        IoIsFileOriginRemote(&file) ||
        file.flags != direct_device_open)
        goto out;
    file.flags = 0;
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
    extension.open = &open_extension;
    open_extension.top_device_hint = middle;
    status = (NTSTATUS)0xc0010084;
    if (IoGetRelatedDeviceObject(&file) != middle)
        goto out;
    open_extension.top_device_hint = unrelated;
    status = (NTSTATUS)0xc0010085;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;
    file_vpb.volume_device = middle;
    file.vpb = &file_vpb;
    open_extension.top_device_hint = base;
    status = (NTSTATUS)0xc0010086;
    if (IoGetRelatedDeviceObject(&file) != top)
        goto out;
    open_extension.top_device_hint = middle;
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
    NTSTATUS status;

    (void)RegistryPath;
    if (!force_base_relocation)
        return (NTSTATUS)0xc0000004;
    {
        NTSTATUS status = test_file_open(DriverObject);

        if (status)
            return status;
    }
    status = test_zw_create_file(DriverObject);
    if (status)
        return status;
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
    status = test_device_stack(DriverObject);
    if (!status)
        *(void **)((unsigned char *)DriverObject + 0x68) = unload;
    return status;
}
