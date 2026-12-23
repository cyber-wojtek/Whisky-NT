/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_CRT_STRINGS_H
#define WHISKY_NT_CRT_STRINGS_H

/* The kernel CRT's error slot is shared, unlike a user CRT's thread errno.
 * Exact unsigned-conversion overflow stores ERANGE at RVA 0xc13048. */
static s32 whisky_nt_crt_errno;

static __noreturn void whisky_nt_crt_access_fault(const void *address, bool write)
{
    struct whisky_seh_exception_record record = {
        .code = WHISKY_NT_STATUS_ACCESS_VIOLATION,
        .parameter_count = 2,
        .information = {write, (unsigned long)address},
    };

    whisky_seh_ExRaiseException(&record);
}

static u8 whisky_nt_crt_read_byte(const char *address)
{
    u8 value;

    if (copy_from_kernel_nofault(&value, address, sizeof(value)))
        whisky_nt_crt_access_fault(address, false);
    return value;
}

static void whisky_nt_crt_write_byte(char *address, u8 value)
{
    if (whisky_copy_to_kernel_nofault(address, &value, sizeof(value)))
        whisky_nt_crt_access_fault(address, true);
}

static void whisky_nt_crt_write_pointer(char **address, const char *value)
{
    if (whisky_copy_to_kernel_nofault(address, &value, sizeof(value)))
        whisky_nt_crt_access_fault(address, true);
}

/* Exact kernel _strupr (0x3d06b0) performs ASCII conversion only. */
static char *WHISKY_NT_MS_ABI whisky_nt__strupr(char *string)
{
    char *cursor = string;
    u8 value;

    if (!string)
        return NULL;
    while ((value = whisky_nt_crt_read_byte(cursor))) {
        if (value >= 'a' && value <= 'z')
            whisky_nt_crt_write_byte(cursor, value - ('a' - 'A'));
        ++cursor;
    }
    return string;
}

/* Exact 0x3d75a0 copies before detecting exhaustion. A range failure clears
 * only destination[0], retaining the target's already copied suffix. */
static s32 WHISKY_NT_MS_ABI whisky_nt_strncpy_s(
    char *destination, size_t capacity, const char *source, size_t count)
{
    char *output = destination;
    size_t remaining = capacity;
    bool truncate = count == SIZE_MAX;

    if (!count && !destination && !capacity)
        return 0;
    if (!destination || !capacity)
        return 22;
    if (!count) {
        whisky_nt_crt_write_byte(destination, 0);
        return 0;
    }
    if (!source) {
        whisky_nt_crt_write_byte(destination, 0);
        return 22;
    }
    while (remaining) {
        u8 value = whisky_nt_crt_read_byte(source++);

        whisky_nt_crt_write_byte(output++, value);
        if (!value)
            return 0;
        --remaining;
        if (!remaining)
            break;
        if (!truncate && !--count) {
            whisky_nt_crt_write_byte(output, 0);
            return 0;
        }
    }
    if (truncate) {
        whisky_nt_crt_write_byte(destination + capacity - 1, 0);
        return 80;
    }
    whisky_nt_crt_write_byte(destination, 0);
    return 34;
}

/* Exact 0x3d7690 includes NUL in the delimiter bitmap and leaves context
 * pointing at the terminating NUL after the final token. */
static char *WHISKY_NT_MS_ABI whisky_nt_strtok_s(
    char *string, const char *delimiters, char **context)
{
    u8 delimiter_bits[32] = {};
    char *cursor, *token;
    u8 value;

    if (!context || !delimiters)
        return NULL;
    cursor = string;
    if (!cursor) {
        if (copy_from_kernel_nofault(&cursor, context, sizeof(cursor)))
            whisky_nt_crt_access_fault(context, false);
        if (!cursor)
            return NULL;
    }
    do {
        value = whisky_nt_crt_read_byte(delimiters++);
        delimiter_bits[value / 8] |= BIT(value % 8);
    } while (value);
    while ((value = whisky_nt_crt_read_byte(cursor)) &&
           (delimiter_bits[value / 8] & BIT(value % 8)))
        ++cursor;
    token = cursor;
    while (value && !(delimiter_bits[value / 8] & BIT(value % 8))) {
        ++cursor;
        value = whisky_nt_crt_read_byte(cursor);
    }
    if (value)
        whisky_nt_crt_write_byte(cursor++, 0);
    whisky_nt_crt_write_pointer(context, cursor);
    return cursor == token ? NULL : token;
}

static u32 whisky_nt_crt_digit(u8 value)
{
    if (value >= '0' && value <= '9')
        return value - '0';
    value |= 0x20;
    if (value >= 'a' && value <= 'z')
        return value - 'a' + 10;
    return 36;
}

/* Exact _strtoui64 wrapper 0x3d0ee0 / worker 0x3d0c8c. The fixed kernel
 * classification table at 0xeb00 marks only ASCII whitespace and digits. */
static u64 WHISKY_NT_MS_ABI whisky_nt__strtoui64(
    const char *string, char **end, s32 base)
{
    const char *cursor = string;
    u64 value = 0, cutoff;
    u32 last_digit, digit;
    u8 byte;
    bool negative = false, converted = false, overflow = false;

    if (end)
        whisky_nt_crt_write_pointer(end, string);
    if (!string || (base && (base < 2 || base > 36)))
        return 0;
    byte = whisky_nt_crt_read_byte(cursor);
    while (byte == ' ' || (byte >= '\t' && byte <= '\r'))
        byte = whisky_nt_crt_read_byte(++cursor);
    if (byte == '+' || byte == '-') {
        negative = byte == '-';
        byte = whisky_nt_crt_read_byte(++cursor);
    }
    if (!base) {
        base = 10;
        if (byte == '0')
            base = (whisky_nt_crt_read_byte(cursor + 1) | 0x20) == 'x' ? 16 : 8;
    }
    if (base == 16 && byte == '0' &&
        (whisky_nt_crt_read_byte(cursor + 1) | 0x20) == 'x') {
        cursor += 2;
        byte = whisky_nt_crt_read_byte(cursor);
    }
    cutoff = div_u64_rem(U64_MAX, base, &last_digit);
    while ((digit = whisky_nt_crt_digit(byte)) < (u32)base) {
        converted = true;
        if (value > cutoff || (value == cutoff && digit > last_digit)) {
            overflow = true;
            /* Without end output, the target stops scanning on overflow. */
            if (!end)
                break;
        } else if (!overflow) {
            value = value * base + digit;
        }
        byte = whisky_nt_crt_read_byte(++cursor);
    }
    if (!converted)
        return 0;
    if (end)
        whisky_nt_crt_write_pointer(end, cursor);
    if (overflow) {
        WRITE_ONCE(whisky_nt_crt_errno, 34);
        value = U64_MAX;
    }
    /* The target applies the sign after overflow saturation as well. */
    return negative ? 0 - value : value;
}

#endif
