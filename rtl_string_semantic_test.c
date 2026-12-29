/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

typedef uint16_t USHORT;
typedef uint8_t UCHAR;
typedef int32_t NTSTATUS;
struct ansi_string { USHORT Length, MaximumLength; uint32_t pad; char *Buffer; };
struct unicode_string { USHORT Length, MaximumLength; uint32_t pad; uint16_t *Buffer; };

extern void RtlInitAnsiString(struct ansi_string *, const char *);
extern uint32_t RtlxAnsiStringToUnicodeSize(const struct ansi_string *);
extern uint32_t RtlxUnicodeStringToAnsiSize(const struct unicode_string *);
extern uint32_t RtlAnsiStringToUnicodeSize(const struct ansi_string *);
extern void RtlCopyUnicodeString(struct unicode_string *, const struct unicode_string *);
extern NTSTATUS RtlUnicodeStringToAnsiString(struct ansi_string *, const struct unicode_string *, UCHAR);
extern void RtlFreeUnicodeString(struct unicode_string *);
extern uint16_t RtlAnsiCharToUnicodeChar(const char **source);
extern int32_t RtlCompareUnicodeString(const struct unicode_string *,
                                       const struct unicode_string *, UCHAR);

struct driver_prefix { uint8_t reserved[0x68]; void (*unload)(void *); };
static void unload(void *driver) { (void)driver; }

static NTSTATUS fail(unsigned step) { return (NTSTATUS)(0xc0000300u + step); }

NTSTATUS DriverEntry(void *driver, void *path)
{
    static const uint16_t source_text[] = { 'A', 0x0104, 0x20ac, 0 };
    static const uint16_t lowercase_text[] = { 'a' };
    static const uint16_t uppercase_text[] = { 'A' };
    static const uint16_t prefix_text[] = { 'A', 'B' };
    static const uint16_t umlaut_lower_text[] = { 0x00e4 };
    static const uint16_t umlaut_upper_text[] = { 0x00c4 };
    struct unicode_string source = { 6, 8, 0, (uint16_t *)source_text };
    struct unicode_string ansi_size_source = { 6, 8, 0,
                                                (uint16_t *)source_text };
    struct unicode_string lowercase;
    struct unicode_string uppercase;
    struct unicode_string prefix;
    struct unicode_string one_character;
    struct unicode_string odd_empty_left;
    struct unicode_string empty_right;
    struct unicode_string umlaut_lower;
    struct unicode_string umlaut_upper;
    uint16_t copied_buffer[4] = { 0xffff, 0xffff, 0xffff, 0xffff };
    struct unicode_string copied = { 0, sizeof(copied_buffer), 0, copied_buffer };
    struct unicode_string short_copy = { 0, 4, 0, copied_buffer };
    struct ansi_string allocated;
    struct ansi_string supplied;
    struct ansi_string size_input;
    char supplied_buffer[8];
    const char codepage_text[] = { (char)0xa5, (char)0x80, 0 };
    const char *cursor = codepage_text;
    NTSTATUS status;
    (void)path;
    ((struct driver_prefix *)driver)->unload = unload;
    if (RtlxUnicodeStringToAnsiSize(&ansi_size_source) != 4)
        return fail(15);
    ansi_size_source.Length = 0;
    if (RtlxUnicodeStringToAnsiSize(&ansi_size_source) != 1)
        return fail(16);
    ansi_size_source.Length = 3;
    if (RtlxUnicodeStringToAnsiSize(&ansi_size_source) != 2)
        return fail(17);
    lowercase.Length = lowercase.MaximumLength = sizeof(lowercase_text);
    lowercase.Buffer = (uint16_t *)lowercase_text;
    uppercase.Length = uppercase.MaximumLength = sizeof(uppercase_text);
    uppercase.Buffer = (uint16_t *)uppercase_text;
    prefix.Length = prefix.MaximumLength = sizeof(prefix_text);
    prefix.Buffer = (uint16_t *)prefix_text;
    one_character.Length = one_character.MaximumLength = sizeof(uint16_t);
    one_character.Buffer = (uint16_t *)prefix_text;
    odd_empty_left.Length = odd_empty_left.MaximumLength = 1;
    odd_empty_left.Buffer = 0;
    empty_right.Length = empty_right.MaximumLength = 0;
    empty_right.Buffer = 0;
    umlaut_lower.Length = umlaut_lower.MaximumLength = sizeof(umlaut_lower_text);
    umlaut_lower.Buffer = (uint16_t *)umlaut_lower_text;
    umlaut_upper.Length = umlaut_upper.MaximumLength = sizeof(umlaut_upper_text);
    umlaut_upper.Buffer = (uint16_t *)umlaut_upper_text;
    if (RtlCompareUnicodeString(&lowercase, &uppercase, 0) != 32 ||
        RtlCompareUnicodeString(&lowercase, &uppercase, 1) != 0)
        return fail(11);
    if (RtlCompareUnicodeString(&prefix, &one_character, 0) != 1 ||
        RtlCompareUnicodeString(&one_character, &prefix, 0) != -1)
        return fail(12);
    if (RtlCompareUnicodeString(&odd_empty_left, &empty_right, 0) != 0)
        return fail(13);
    if (RtlCompareUnicodeString(&umlaut_lower, &umlaut_upper, 1) != 0)
        return fail(14);
    RtlCopyUnicodeString(&copied, &source);
    if (copied.Length != source.Length || copied_buffer[0] != 'A' ||
        copied_buffer[1] != 0x0104 || copied_buffer[2] != 0x20ac ||
        copied_buffer[3] != 0)
        return fail(5);
    RtlCopyUnicodeString(&short_copy, &source);
    if (short_copy.Length != 4 || copied_buffer[0] != 'A' ||
        copied_buffer[1] != 0x0104 || copied_buffer[2] != 0x20ac)
        return fail(6);
    RtlCopyUnicodeString(&copied, 0);
    if (copied.Length != 0)
        return fail(7);
    allocated.Length = allocated.MaximumLength = allocated.pad = 0;
    allocated.Buffer = 0;
    supplied.Length = supplied.MaximumLength = supplied.pad = 0;
    supplied.Buffer = 0;
    size_input.Length = 3;
    size_input.MaximumLength = 3;
    size_input.pad = 0;
    size_input.Buffer = (char *)codepage_text;
    if (RtlxAnsiStringToUnicodeSize(&size_input) != 8 ||
        RtlAnsiStringToUnicodeSize(&size_input) != 8)
        return fail(8);
    size_input.Length = 0;
    if (RtlxAnsiStringToUnicodeSize(&size_input) != 2)
        return fail(9);
    size_input.Length = 0xffff;
    if (RtlxAnsiStringToUnicodeSize(&size_input) != 0x20000)
        return fail(10);
    size_input.Length = 3;
    for (unsigned i = 0; i < sizeof(supplied_buffer); ++i)
        supplied_buffer[i] = 0;
    status = RtlUnicodeStringToAnsiString(&allocated, &source, 1);
    if (status || allocated.Length != 3 || allocated.MaximumLength != 4 ||
        allocated.Buffer[0] != 'A' || (unsigned char)allocated.Buffer[1] != 0xa5 ||
        (unsigned char)allocated.Buffer[2] != 0x80 || allocated.Buffer[3] != 0)
        return fail(1);
    RtlFreeUnicodeString((struct unicode_string *)&allocated);
    supplied.Buffer = supplied_buffer;
    supplied.MaximumLength = sizeof(supplied_buffer);
    status = RtlUnicodeStringToAnsiString(&supplied, &source, 0);
    if (status || supplied.Length != 3 || supplied_buffer[3] != 0)
        return fail(2);
    supplied.MaximumLength = 3;
    status = RtlUnicodeStringToAnsiString(&supplied, &source, 0);
    if (status != (NTSTATUS)0x80000005u)
        return fail(3);
    if (RtlAnsiCharToUnicodeChar(&cursor) != 0x0104 ||
        cursor != codepage_text + 1 ||
        RtlAnsiCharToUnicodeChar(&cursor) != 0x20ac ||
        cursor != codepage_text + 2)
        return fail(4);
    return 0;
}
