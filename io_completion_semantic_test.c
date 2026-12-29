typedef unsigned long long ULONG_PTR;
typedef unsigned long long SIZE_T;
typedef unsigned long long HANDLE;
typedef unsigned long ULONG;
typedef long NTSTATUS;
typedef unsigned char BOOLEAN;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xc0000008)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xc0000022)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bb)
#define IO_COMPLETION_QUERY_STATE 0x0001
#define IO_COMPLETION_MODIFY_STATE 0x0002
#define IO_COMPLETION_ALL_ACCESS 0x001f0003

typedef struct _IO_STATUS_BLOCK {
    union { NTSTATUS Status; void *Pointer; } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

typedef struct _FILE_IO_COMPLETION_INFORMATION {
    void *KeyContext;
    void *ApcContext;
    IO_STATUS_BLOCK IoStatusBlock;
} FILE_IO_COMPLETION_INFORMATION;

typedef struct _OBJECT_ATTRIBUTES_TEST {
    ULONG Length;
    ULONG Padding;
    unsigned long long RootDirectory;
    unsigned long long ObjectName;
    ULONG Attributes;
    ULONG Padding2;
    unsigned long long SecurityDescriptor;
    unsigned long long SecurityQualityOfService;
} OBJECT_ATTRIBUTES_TEST;

extern NTSTATUS ZwCreateIoCompletion(HANDLE *, ULONG, void *, ULONG);
extern NTSTATUS ZwRemoveIoCompletionEx(HANDLE, FILE_IO_COMPLETION_INFORMATION *,
                                       ULONG, ULONG *, const long long *, BOOLEAN);
extern NTSTATUS IoSetIoCompletionEx(void *, void *, void *, ULONG,
                                    ULONG_PTR, unsigned char, void *);
extern NTSTATUS ObReferenceObjectByHandle(HANDLE, ULONG, void *, unsigned char,
                                          void **, void *);
extern void ObfDereferenceObject(void *);
extern NTSTATUS ZwClose(HANDLE);

static const long long immediate_timeout = 0;
static const ULONG key_sentinel = 0x51a7c39d;
static const ULONG apc_sentinel = 0x7e2046b1;

struct driver_object_prefix {
    unsigned char prefix[0x68];
    void (*unload)(void *);
};

static void completion_test_unload(void *driver)
{
    (void)driver;
}

static void (*volatile completion_test_unload_pointer)(void *) =
    completion_test_unload;

NTSTATUS DriverEntry(struct driver_object_prefix *driver_object,
                     void *registry_path)
{
    HANDLE handle = 0;
    HANDLE modify_handle = 0;
    void *object = 0;
    void *modify_object = 0;
    OBJECT_ATTRIBUTES_TEST unsupported_attributes = {0};
    ULONG removed = 0;
    FILE_IO_COMPLETION_INFORMATION entries[2];
    NTSTATUS status;

    (void)registry_path;
    driver_object->unload = completion_test_unload_pointer;
    entries[0].KeyContext = 0;
    entries[0].ApcContext = 0;
    entries[0].IoStatusBlock.u.Status = 0;
    entries[0].IoStatusBlock.Information = 0;
    entries[1].KeyContext = 0;
    entries[1].ApcContext = 0;
    entries[1].IoStatusBlock.u.Status = 0;
    entries[1].IoStatusBlock.Information = 0;
    unsupported_attributes.Length = sizeof(unsupported_attributes);
    unsupported_attributes.ObjectName = 1;
    status = ZwCreateIoCompletion(&handle, IO_COMPLETION_ALL_ACCESS,
                                  &unsupported_attributes, 0);
    if (status != STATUS_NOT_SUPPORTED || handle)
        return (NTSTATUS)0xc0010008;
    status = ZwCreateIoCompletion(&handle, IO_COMPLETION_ALL_ACCESS, 0, 0);
    if (status != STATUS_SUCCESS || !handle)
        return (NTSTATUS)0xc0010001;
    status = ObReferenceObjectByHandle(handle, IO_COMPLETION_MODIFY_STATE,
                                       0, 0, &object, 0);
    if (status != STATUS_SUCCESS || !object) {
        ZwClose(handle);
        return (NTSTATUS)0xc0010002;
    }
    status = ZwRemoveIoCompletionEx(handle, entries, 1, &removed,
                                    &immediate_timeout, 0);
    if (status != STATUS_TIMEOUT || removed != 0) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc0010003;
    }
    status = IoSetIoCompletionEx(object, (void *)&key_sentinel,
                                 (void *)&apc_sentinel, 0x80000005,
                                 0x123456789abcdef0ULL, 0, 0);
    if (status != STATUS_SUCCESS) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc0010004;
    }
    status = ZwRemoveIoCompletionEx(handle, entries, 2, &removed,
                                    &immediate_timeout, 0);
    if (status != STATUS_SUCCESS || removed != 1 ||
        entries[0].KeyContext != (void *)&key_sentinel ||
        entries[0].ApcContext != (void *)&apc_sentinel ||
        entries[0].IoStatusBlock.u.Status != (NTSTATUS)0x80000005 ||
        entries[0].IoStatusBlock.Information != 0x123456789abcdef0ULL) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc0010005;
    }
    status = ZwRemoveIoCompletionEx((HANDLE)0xdeadbeef, entries, 1,
                                    &removed, &immediate_timeout, 0);
    if (status != STATUS_INVALID_HANDLE) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc0010006;
    }
    status = ZwCreateIoCompletion(&modify_handle, IO_COMPLETION_MODIFY_STATE,
                                  0, 0);
    if (status != STATUS_SUCCESS || !modify_handle) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc0010009;
    }
    status = ZwRemoveIoCompletionEx(modify_handle, entries, 1, &removed,
                                    &immediate_timeout, 0);
    if (status != STATUS_TIMEOUT || removed != 0) {
        ZwClose(modify_handle);
        ObfDereferenceObject(object);
        ZwClose(handle);
        return status;
    }
    ZwClose(modify_handle);
    ObfDereferenceObject(object);
    status = ZwClose(handle);
    if (status != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010007;
    return STATUS_SUCCESS;
}
