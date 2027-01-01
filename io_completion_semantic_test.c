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

extern void *KeGetCurrentThread(void);
extern ULONG KeQueryActiveProcessorCountEx(unsigned short);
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

struct mini_packet {
    void *flink, *blink;
    unsigned char type, reserved[7];
    void *key, *apc;
    ULONG status, padding;
    ULONG_PTR information;
    void (*release)(void *, void *);
    void *context;
    unsigned char allocated;
};
static volatile ULONG releases;
static struct mini_packet mini;
static void released(void *packet, void *context)
{
    if (packet != &mini || context != &releases || mini.flink ||
        mini.key != &mini || mini.information != 789)
        releases = 100;
    ++releases;
}

static NTSTATUS inspect_queue(HANDLE handle, unsigned char *port)
{
    FILE_IO_COMPLETION_INFORMATION results[2];
    unsigned char *thread = KeGetCurrentThread();
    void *volatile *head = (void *volatile *)(port + 0x18);
    ULONG removed = 99;
    NTSTATUS status;

    if (port[0] != 4 || port[2] != 0x10 ||
        *(volatile ULONG *)(port + 0x2c) != KeQueryActiveProcessorCountEx(0xffff) ||
        *(volatile ULONG *)(port + 4) || *head != head)
        return (NTSTATUS)0xc0010010;
    status = ZwRemoveIoCompletionEx(handle, results, 0, &removed, &immediate_timeout, 0);
    if (status != (NTSTATUS)0xc000000d || removed != 99)
        return (NTSTATUS)0xc0010011;
    status = ZwRemoveIoCompletionEx(handle, results, 0x8000000, &removed, &immediate_timeout, 0);
    if (status != (NTSTATUS)0xc000000d || removed != 99)
        return (NTSTATUS)0xc0010012;
    status = IoSetIoCompletionEx(port, port, thread, 0, 123, 1, 0);
    if (status || *(volatile ULONG *)(port + 4) != 1 || *head == head ||
        ((volatile unsigned char *)*head)[0x10] != 3)
        return (NTSTATUS)0xc0010013;
    status = IoSetIoCompletionEx(port, thread, port, 0x80000005, 456, 0, 0);
    if (status || *(volatile ULONG *)(port + 4) != 2 ||
        ((volatile unsigned char *)head[1])[0x10] != 1)
        return (NTSTATUS)0xc0010014;
    status = ZwRemoveIoCompletionEx(handle, results, 65537, &removed, &immediate_timeout, 0);
    if (status || removed != 2 || results[0].KeyContext != port ||
        results[0].ApcContext != thread || results[0].IoStatusBlock.Information != 123 ||
        results[1].KeyContext != thread || results[1].ApcContext != port ||
        results[1].IoStatusBlock.Information != 456 ||
        results[1].IoStatusBlock.u.Status != (NTSTATUS)0x80000005 ||
        *(volatile ULONG *)(port + 4) || *head != head)
        return (NTSTATUS)0xc0010015;
    if (*(void *volatile *)(thread + 0xe8) != port ||
        *(void *volatile *)(port + 0x30) != thread + 0x208 ||
        *(volatile ULONG *)(port + 0x28) != 1)
        return (NTSTATUS)0xc0010016;
    mini.type = 4;
    mini.release = released;
    mini.context = (void *)&releases;
    for (ULONG i = 0; i < 2; ++i) {
        status = IoSetIoCompletionEx(port, &mini, 0, 0, 789, 1, &mini);
        if (status || *head != &mini || releases != i)
            return (NTSTATUS)0xc0010017;
        status = IoSetIoCompletionEx(port, 0, 0, 0, 0, 0, &mini);
        if (status != (NTSTATUS)0xc000000d || mini.information != 789)
            return (NTSTATUS)0xc0010018;
        status = ZwRemoveIoCompletionEx(handle, results, 1, &removed, &immediate_timeout, 0);
        if (status || removed != 1 || results[0].KeyContext != &mini ||
            results[0].IoStatusBlock.Information != 789 || releases != i + 1)
            return (NTSTATUS)0xc0010019;
    }
    return 0;
}

extern void PsTerminateSystemThread(NTSTATUS);
extern NTSTATUS PsCreateSystemThread(HANDLE *, ULONG, void *, HANDLE, void *,
                                     void (*)(void *), void *);
extern NTSTATUS ZwWaitForSingleObject(HANDLE, BOOLEAN, const long long *);
extern NTSTATUS KeDelayExecutionThread(BOOLEAN, BOOLEAN, const long long *);
extern void KeInitializeEvent(void *, ULONG, BOOLEAN);
extern long KeSetEvent(void *, long, BOOLEAN);
extern NTSTATUS KeWaitForSingleObject(void *, ULONG, BOOLEAN, BOOLEAN,
                                      const long long *);
extern BOOLEAN KeAlertThread(void *, BOOLEAN);

struct consumer {
    void *thread;
    NTSTATUS status;
    ULONG removed;
    FILE_IO_COMPLETION_INFORMATION entry;
};
static struct consumer workers[3];
static unsigned char *queue;
static HANDLE queue_handle;
static ULONG_PTR older_done[3];
static const long long bound = -50000000;
static volatile ULONG slot_error;

extern void KeInitializeApc(void *, void *, BOOLEAN, void *, void *, void *,
                            BOOLEAN, void *);
extern BOOLEAN KeInsertQueueApc(void *, void *, void *, long);
extern BOOLEAN KeGetCurrentIrql(void);

static ULONG_PTR wait_apc[11];
static volatile ULONG apc_result;

static void before_sleep(void *apc, void **normal, void **context,
                         void **first, void **second)
{
    ULONG result = 1;

    if (apc != wait_apc || *normal || *context)
        result = 2;
    if (*first != &workers[0] || *second != &workers[1])
        result = 3;
    if (KeGetCurrentIrql() != 1)
        result = 4;
    if (KeGetCurrentThread() != workers[0].thread || apc_result)
        result = 5;
    __atomic_store_n(&apc_result, result, __ATOMIC_RELEASE);
}

static void consume(void *arg)
{
    struct consumer *worker = arg;
    __atomic_store_n(&worker->thread, KeGetCurrentThread(), __ATOMIC_RELEASE);
    if (worker == &workers[0]) {
        /* Insertion wakes the running thread before the wait begins. */
        KeInitializeApc(wait_apc, KeGetCurrentThread(), 0, before_sleep,
                        0, 0, 0, 0);
        if (!KeInsertQueueApc(wait_apc, &workers[0], &workers[1], 0))
            __atomic_store_n(&apc_result, 6, __ATOMIC_RELEASE);
    }
    worker->removed = 99;
    worker->status = ZwRemoveIoCompletionEx(queue_handle, &worker->entry, 1,
                                            &worker->removed, &bound,
                                            worker == &workers[2]);
    if (worker == &workers[1] && !worker->status) {
        /* This thread occupies the only slot until it actually blocks. */
        if (IoSetIoCompletionEx(queue, &workers[0], 0, 0, 202, 0, 0) ||
            *(volatile ULONG *)(queue + 4) != 1 ||
            *(volatile ULONG *)(queue + 0x28) != 1)
            slot_error = 1;
        if (KeWaitForSingleObject(older_done, 0, 0, 0, &bound))
            slot_error = 2;
    }
    if (worker == &workers[0])
        KeSetEvent(older_done, 0, 0);
    PsTerminateSystemThread(0);
}

static int wait_for_head(struct consumer *worker)
{
    const long long poll = -10000;
    void *volatile *head = (void *volatile *)(queue + 8);
    for (ULONG i = 0; i != 750; ++i) {
        void *thread = __atomic_load_n(&worker->thread, __ATOMIC_ACQUIRE);
        unsigned char *block = __atomic_load_n(head, __ATOMIC_ACQUIRE);
        if (worker == &workers[0] &&
            !__atomic_load_n(&apc_result, __ATOMIC_ACQUIRE)) {
            KeDelayExecutionThread(0, 0, &poll);
            continue;
        }
        if (thread && block && block != (void *)head &&
            block[0x10] == 3 && *(void **)(block + 0x18) == thread &&
            *(void **)(block + 0x20) == queue)
            return 1;
        KeDelayExecutionThread(0, 0, &poll);
    }
    return 0;
}

static NTSTATUS check_contention(void)
{
    static OBJECT_ATTRIBUTES_TEST attr = {sizeof(attr), 0, 0, 0, 0x200, 0, 0, 0};
    HANDLE threads[3];
    NTSTATUS error = 0;
    ULONG started = 0;

    KeInitializeEvent(older_done, 0, 0);
    if (ZwCreateIoCompletion(&queue_handle, IO_COMPLETION_ALL_ACCESS, &attr, 1))
        return (NTSTATUS)0xc0010020;
    if (ObReferenceObjectByHandle(queue_handle, IO_COMPLETION_MODIFY_STATE,
                                   0, 0, (void **)&queue, 0)) {
        ZwClose(queue_handle);
        return (NTSTATUS)0xc0010021;
    }
    if (*(volatile ULONG *)(queue + 0x2c) != 1)
        error = (NTSTATUS)0xc0010022;
    for (ULONG i = 0; !error && i != 3; ++i) {
        if (PsCreateSystemThread(&threads[i], 0x100000, 0, 0, 0, consume, &workers[i])) {
            error = (NTSTATUS)0xc0010023;
            break;
        }
        ++started;
        if (!wait_for_head(&workers[i]))
            error = (NTSTATUS)(0xc0010024 + i);
        if (!i && __atomic_load_n(&apc_result, __ATOMIC_ACQUIRE) != 1)
            error = (NTSTATUS)(0xc0010030 + apc_result);
    }
    if (!error) {
        KeAlertThread(workers[2].thread, 0);
        if (ZwWaitForSingleObject(threads[2], 0, &bound) ||
            workers[2].status != (NTSTATUS)0x101 || workers[2].removed ||
            !wait_for_head(&workers[1]))
            error = (NTSTATUS)0xc0010027;
    }
    if (!error && IoSetIoCompletionEx(queue, &workers[1], 0, 0, 101, 0, 0))
        error = (NTSTATUS)0xc0010028;
    if (error) {
        KeSetEvent(older_done, 0, 0);
        for (ULONG i = 0; i < started; ++i)
            IoSetIoCompletionEx(queue, 0, 0, 0, 0, 0, 0);
    }
    for (ULONG i = 0; i < started; ++i) {
        if (ZwWaitForSingleObject(threads[i], 0, &bound) && !error)
            error = (NTSTATUS)0xc0010029;
        if (ZwClose(threads[i]) && !error)
            error = (NTSTATUS)0xc001002a;
    }
    if (!error && (apc_result != 1 || slot_error || workers[0].status || workers[1].status ||
                   workers[0].removed != 1 || workers[1].removed != 1 ||
                   workers[1].entry.KeyContext != &workers[1] ||
                   workers[0].entry.KeyContext != &workers[0] ||
                   workers[1].entry.IoStatusBlock.Information != 101 ||
                   workers[0].entry.IoStatusBlock.Information != 202))
        error = (NTSTATUS)0xc001002b;
    if (!error && (*(volatile ULONG *)(queue + 4) ||
                   *(volatile ULONG *)(queue + 0x28) ||
                   *(void *volatile *)(queue + 8) != queue + 8 ||
                   *(void *volatile *)(queue + 0x30) != queue + 0x30))
        error = (NTSTATUS)0xc001002c;
    ObfDereferenceObject(queue);
    if (ZwClose(queue_handle) && !error)
        error = (NTSTATUS)0xc001002d;
    return error;
}

NTSTATUS DriverEntry(struct driver_object_prefix *driver_object,
                     void *registry_path)
{
    HANDLE handle = 0;
    HANDLE modify_handle = 0;
    void *object = 0;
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
    status = inspect_queue(handle, object);
    if (status) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return status;
    }
    status = ZwRemoveIoCompletionEx(handle, entries, 1, &removed,
                                    &immediate_timeout, 0);
    if (status != STATUS_TIMEOUT || removed != 0) {
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc0010003;
    }
    {
        const long long relative = -100000;
        removed = 7;
        status = ZwRemoveIoCompletionEx(handle, entries, 1, &removed, &relative, 0);
        if (status != STATUS_TIMEOUT || removed) {
            ObfDereferenceObject(object);
            ZwClose(handle);
            return (NTSTATUS)0xc001000a;
        }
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
    removed = 77;
    status = ZwRemoveIoCompletionEx((HANDLE)0xdeadbeef, entries, 1,
                                    &removed, &immediate_timeout, 0);
    if (status != STATUS_INVALID_HANDLE || removed != 77) {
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
    if (status != STATUS_TIMEOUT || removed != 0 ||
        *(volatile ULONG *)((unsigned char *)object + 0x28) ||
        *(void *volatile *)((unsigned char *)object + 0x30) != (unsigned char *)object + 0x30) {
        ZwClose(modify_handle);
        ObfDereferenceObject(object);
        ZwClose(handle);
        return (NTSTATUS)0xc001000b;
    }
    ZwClose(modify_handle);
    ObfDereferenceObject(object);
    status = ZwClose(handle);
    if (status != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010007;
    return check_contention();
}
