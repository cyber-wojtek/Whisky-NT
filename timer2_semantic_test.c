#include <stddef.h>
#include <stdint.h>

typedef uint8_t UCHAR;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef int64_t LONGLONG;

__declspec(dllimport) void KeInitializeTimer2(void *, void *, void *, ULONG);
__declspec(dllimport) UCHAR KeSetTimer2(void *, LONGLONG, uint64_t, const void *);
__declspec(dllimport) UCHAR KeCancelTimer2(void *, const void *);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);

void *memset(void *destination, int value, uint64_t length)
{
    UCHAR *bytes = destination;
    for (uint64_t index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}

__declspec(dllimport) void *KeInitializeEvent(void *, UCHAR, UCHAR);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, UCHAR);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *, ULONG, UCHAR, UCHAR, const LONGLONG *);

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(void *) = unload;
static uint64_t timer_storage[0x100 / sizeof(uint64_t)];
static uint64_t completed[3];
static volatile ULONG callback_count;
static volatile UCHAR periodic_cancel;
static volatile UCHAR cancel_from_callback;
static volatile UCHAR callback_irql;
static void timer_callback(void *timer, void *context, void *arg1, void *arg2)
{
    (void)arg1;
    (void)arg2;
    if (context != (void *)0x1234 || timer != (void *)timer_storage)
        return;
    callback_irql = KeGetCurrentIrql();
    if (cancel_from_callback)
        periodic_cancel = KeCancelTimer2(timer, NULL);
    ++callback_count;
    KeSetEvent(completed, 0, 0);
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    void *timer = timer_storage;
    LONGLONG timeout = -50000000;
    LONGLONG range[2] = {0, -1};
    (void)registry_path;
    *(void **)((UCHAR *)driver_object + 0x68) = unload_pointer;
    KeInitializeEvent(completed, 0, 0);

    KeInitializeTimer2(timer, timer_callback, (void *)0x1234, 0x80000008);
    if (KeCancelTimer2(timer, NULL) != 0)
        return (NTSTATUS)0xc0020160;
    if (KeSetTimer2(timer, -10000, 0, range) != 0)
        return (NTSTATUS)0xc0020161;
    if (KeSetTimer2(timer, -10000, 0, range) != 1)
        return (NTSTATUS)0xc0020162;
    if (KeCancelTimer2(timer, NULL) != 1)
        return (NTSTATUS)0xc0020163;
    if (KeCancelTimer2(timer, NULL) != 0)
        return (NTSTATUS)0xc0020164;

    /* Unlimited coalescing is valid for the cancel cases above. Bound
     * delivery separately with no additional expiration tolerance. */
    range[1] = 0;
    if (KeSetTimer2(timer, -10000, 0, range))
        return (NTSTATUS)0xc0020167;
    NTSTATUS wait = KeWaitForSingleObject(completed, 0, 0, 0, &timeout);
    KeCancelTimer2(timer, NULL);
    if (wait || callback_count != 1 || callback_irql != 2)
        return (NTSTATUS)0xc0020168;

    KeInitializeEvent(completed, 0, 0);
    cancel_from_callback = 1;
    if (KeSetTimer2(timer, -10000, 10000000, range))
        return (NTSTATUS)0xc0020169;
    wait = KeWaitForSingleObject(completed, 0, 0, 0, &timeout);
    if (wait || !periodic_cancel || callback_count != 2 ||
        callback_irql != 2 || KeCancelTimer2(timer, NULL))
        return (NTSTATUS)0xc002016a;

    KeInitializeTimer2(timer, (void *)0, (void *)0, 8);
    if (KeSetTimer2(timer, -1000, 1000, (void *)0) != 0)
        return (NTSTATUS)0xc0020165;
    if (KeCancelTimer2(timer, NULL) != 1)
        return (NTSTATUS)0xc0020166;
    return 0;
}
