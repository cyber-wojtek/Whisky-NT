#include <stdint.h>
#include <stddef.h>

typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef struct { USHORT Length, MaximumLength; ULONG Padding; uint16_t *Buffer; } UNICODE_STRING;
__declspec(dllimport) NTSTATUS RtlAppendUnicodeStringToString(
    UNICODE_STRING *destination, const UNICODE_STRING *source);
static void DriverUnload(void *driver) { (void)driver; }
static void (*volatile unload_target)(void *) = DriverUnload;

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    uint16_t destination_buffer[8] = { 'A', 'B', 0xeeee, 0xeeee };
    uint16_t source_buffer[3] = { 'C', 'D', 'E' };
    UNICODE_STRING destination = { 4, 12, 0, destination_buffer };
    UNICODE_STRING source = { 6, 6, 0, source_buffer };
    UNICODE_STRING empty = { 0, 0, 0, NULL };
    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_target;
    if (RtlAppendUnicodeStringToString(&destination, &source) ||
        destination.Length != 10 || destination_buffer[0] != 'A' ||
        destination_buffer[1] != 'B' || destination_buffer[2] != 'C' ||
        destination_buffer[3] != 'D' || destination_buffer[4] != 'E' ||
        destination_buffer[5] != 0)
        return (NTSTATUS)0xc0024101;
    destination.Length = 2;
    destination.MaximumLength = 6;
    destination_buffer[1] = 'Z';
    if (RtlAppendUnicodeStringToString(&destination, &source) !=
            (NTSTATUS)0xc0000023 || destination.Length != 2 ||
        destination_buffer[1] != 'Z')
        return (NTSTATUS)0xc0024102;
    destination.Length = 2;
    destination.MaximumLength = 8;
    destination_buffer[1] = 'B';
    destination_buffer[2] = 0xeeee;
    destination_buffer[4] = 0xeeee;
    NTSTATUS boundary_status = RtlAppendUnicodeStringToString(
        &destination, &source);
    if (boundary_status)
        return (NTSTATUS)0xc0024110;
    if (destination.Length != 8)
        return (NTSTATUS)0xc0024111;
    if (destination_buffer[1] != 'C')
        return (NTSTATUS)0xc0024112;
    if (destination_buffer[2] != 'D')
        return (NTSTATUS)0xc0024113;
    if (destination_buffer[3] != 'E')
        return (NTSTATUS)0xc0024114;
    if (destination_buffer[4] != 0xeeee)
        return (NTSTATUS)0xc0024115;
    if (RtlAppendUnicodeStringToString(NULL, &empty))
        return (NTSTATUS)0xc0024104;
    return 0;
}
