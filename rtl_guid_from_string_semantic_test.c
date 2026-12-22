#include <stdint.h>
#include <stddef.h>

typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef struct { USHORT Length, MaximumLength; ULONG Padding; uint16_t *Buffer; } UNICODE_STRING;
__declspec(dllimport) NTSTATUS RtlGUIDFromString(
    const UNICODE_STRING *string, void *guid);
static void DriverUnload(void *driver) { (void)driver; }
static void (*volatile unload_target)(void *) = DriverUnload;

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    static const uint16_t text[] =
        u"{e1233993-eaa4-470f-9de7-a351c1b6fb71}";
    static const uint8_t expected[16] = {
        0x93,0x39,0x23,0xe1,0xa4,0xea,0x0f,0x47,
        0x9d,0xe7,0xa3,0x51,0xc1,0xb6,0xfb,0x71,
    };
    uint8_t guid[16];
    UNICODE_STRING string = { sizeof(text)-2, sizeof(text), 0, (uint16_t *)text };
    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_target;
    for (unsigned int index = 0; index < sizeof(guid); ++index)
        guid[index] = 0xa5;
    if (RtlGUIDFromString(&string, guid))
        return (NTSTATUS)0xc0024201;
    for (unsigned int index = 0; index < sizeof(guid); ++index)
        if (guid[index] != expected[index])
            return (NTSTATUS)(0xc0024210 + index);
    string.Length -= 2;
    if (RtlGUIDFromString(&string, guid) != (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024202;
    string = (UNICODE_STRING){ 0, 0, 0, NULL };
    if (RtlGUIDFromString(&string, guid) != (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024203;
    return 0;
}
