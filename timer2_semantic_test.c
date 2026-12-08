#include <stdint.h>

typedef uint8_t UCHAR;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef int64_t LONGLONG;

__declspec(dllimport) void KeInitializeTimer2(void *, void *, void *, ULONG);
__declspec(dllimport) UCHAR KeSetTimer2(void *, LONGLONG, uint64_t, const void *);
__declspec(dllimport) UCHAR KeCancelTimer2(void *);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);

void *memset(void *destination, int value, uint64_t length)
{
    UCHAR *bytes = destination;
    for (uint64_t index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}

static volatile ULONG callback_count;
static volatile UCHAR callback_irql;
static void timer_callback(void *timer, void *context, void *arg1, void *arg2)
{
    (void)timer; (void)context; (void)arg1; (void)arg2;
    callback_irql = KeGetCurrentIrql();
    ++callback_count;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    UCHAR timer[0x100] = {};
    LONGLONG range[2] = {0, -1};
    (void)driver_object; (void)registry_path;

    KeInitializeTimer2(timer, timer_callback, (void *)0x1234, 0x80000008);
    if (KeCancelTimer2(timer) != 0)
        return (NTSTATUS)0xc0020160;
    if (KeSetTimer2(timer, -10000, 0, range) != 0)
        return (NTSTATUS)0xc0020161;
    if (KeSetTimer2(timer, -10000, 0, range) != 1)
        return (NTSTATUS)0xc0020162;
    if (KeCancelTimer2(timer) != 1)
        return (NTSTATUS)0xc0020163;
    if (KeCancelTimer2(timer) != 0)
        return (NTSTATUS)0xc0020164;

    KeInitializeTimer2(timer, (void *)0, (void *)0, 8);
    if (KeSetTimer2(timer, -1000, 1000, (void *)0) != 0)
        return (NTSTATUS)0xc0020165;
    if (KeCancelTimer2(timer) != 1)
        return (NTSTATUS)0xc0020166;
    return 0;
}
