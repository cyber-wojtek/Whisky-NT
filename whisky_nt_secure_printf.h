/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_SECURE_PRINTF_H
#define WHISKY_NT_SECURE_PRINTF_H

enum whisky_printf_result {
    PRINTF_OK,
    PRINTF_INVALID,
    PRINTF_FULL,
    PRINTF_ACCESS_FAULT,
};

enum whisky_printf_state {
    PRINTF_TEXT,
    PRINTF_PERCENT,
    PRINTF_FLAGS,
    PRINTF_WIDTH,
    PRINTF_DOT,
    PRINTF_PRECISION,
    PRINTF_SIZE,
    PRINTF_TYPE,
    PRINTF_REJECT,
};

enum whisky_printf_flag {
    PRINTF_PLUS = BIT(0),
    PRINTF_SPACE = BIT(1),
    PRINTF_LEFT = BIT(2),
    PRINTF_ZERO = BIT(3),
    PRINTF_LONG = BIT(4),
    PRINTF_SHORT = BIT(5),
    PRINTF_ALT = BIT(6),
    PRINTF_WIDE = BIT(7),
    PRINTF_LONGLONG = BIT(8),
    PRINTF_PTRSIZE = BIT(9),
};

struct whisky_printf_output {
    char *next;
    size_t remaining;
    enum whisky_printf_result result;
};

struct whisky_printf_field {
    unsigned int flags;
    s32 width;
    s32 precision;
};

static u8 whisky_printf_byte(struct whisky_printf_output *out, const void *at)
{
    u8 byte = 0;

    if (copy_from_kernel_nofault(&byte, at, sizeof(byte)))
        out->result = PRINTF_ACCESS_FAULT;
    return byte;
}

static u16 whisky_printf_wchar(struct whisky_printf_output *out, const void *at)
{
    u16 unit = 0;

    if (copy_from_kernel_nofault(&unit, at, sizeof(unit)))
        out->result = PRINTF_ACCESS_FAULT;
    return unit;
}

static void whisky_printf_emit(struct whisky_printf_output *out, u8 byte)
{
    if (out->result != PRINTF_OK)
        return;
    if (!out->remaining) {
        out->result = PRINTF_FULL;
        return;
    }
    if (whisky_copy_to_kernel_nofault(out->next, &byte, sizeof(byte))) {
        out->result = PRINTF_ACCESS_FAULT;
        return;
    }
    out->next++;
    out->remaining--;
}

static void whisky_printf_pad(struct whisky_printf_output *out, s32 n, u8 byte)
{
    for (; n > 0 && out->result == PRINTF_OK; --n)
        whisky_printf_emit(out, byte);
}

static enum whisky_printf_state whisky_printf_transition(
    enum whisky_printf_state state, u8 byte)
{
    /* Rows classify the next byte. Columns are percent through size.
     * The kernel secure formatter deliberately omits floating point and %n. */
    static const u8 transitions[][6] = {
        { PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT },
        { PRINTF_TEXT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT },
        { PRINTF_DOT, PRINTF_DOT, PRINTF_DOT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT },
        { PRINTF_WIDTH, PRINTF_WIDTH, PRINTF_REJECT, PRINTF_PRECISION, PRINTF_REJECT, PRINTF_REJECT },
        { PRINTF_FLAGS, PRINTF_FLAGS, PRINTF_WIDTH, PRINTF_PRECISION, PRINTF_PRECISION, PRINTF_REJECT },
        { PRINTF_WIDTH, PRINTF_WIDTH, PRINTF_WIDTH, PRINTF_PRECISION, PRINTF_PRECISION, PRINTF_REJECT },
        { PRINTF_FLAGS, PRINTF_FLAGS, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT, PRINTF_REJECT },
        { PRINTF_SIZE, PRINTF_SIZE, PRINTF_SIZE, PRINTF_SIZE, PRINTF_SIZE, PRINTF_SIZE },
        { PRINTF_TYPE, PRINTF_TYPE, PRINTF_TYPE, PRINTF_TYPE, PRINTF_TYPE, PRINTF_TYPE },
    };
    unsigned int type = 0;

    if (byte == '%')
        type = 1;
    else if (byte == '.')
        type = 2;
    else if (byte == '*')
        type = 3;
    else if (byte == '0')
        type = 4;
    else if (byte >= '1' && byte <= '9')
        type = 5;
    else if (byte && strchr(" #+-", byte))
        type = 6;
    else if (byte && strchr("FILNhjltwz", byte))
        type = 7;
    else if (byte && strchr("CSXZcdiopsux", byte))
        type = 8;
    return transitions[type][state - PRINTF_PERCENT];
}

static bool whisky_printf_size(struct whisky_printf_output *out,
    const char **format, struct whisky_printf_field *field, u8 modifier)
{
    u8 next;

    switch (modifier) {
    case 'h':
        field->flags |= PRINTF_SHORT;
        break;
    case 'l':
        if (whisky_printf_byte(out, *format) == 'l') {
            ++*format;
            field->flags |= PRINTF_LONGLONG;
        } else {
            field->flags |= PRINTF_LONG;
        }
        break;
    case 'w':
        field->flags |= PRINTF_WIDE;
        break;
    case 'j':
        field->flags |= PRINTF_PTRSIZE;
        break;
    case 'I':
    case 't':
    case 'z':
        field->flags |= PRINTF_PTRSIZE;
        next = whisky_printf_byte(out, *format);
        if (modifier == 'I' && (next == '6' || next == '3')) {
            u8 digit = whisky_printf_byte(out, *format + 1);

            if ((next == '6' && digit == '4') || (next == '3' && digit == '2')) {
                *format += 2;
                if (next == '3')
                    field->flags &= ~PRINTF_PTRSIZE;
                break;
            }
        }
        if (!next || !strchr("Xdioux", next)) {
            whisky_printf_emit(out, modifier);
            return false;
        }
        break;
    }
    return out->result == PRINTF_OK;
}

static void whisky_printf_number(struct whisky_printf_field *field, u8 type,
    u64 value, char *end, const char **text, u32 *length, char prefix[2],
    u32 *prefix_length)
{
    const char *digits = (type == 'X' || type == 'p') ?
        "0123456789ABCDEF" : "0123456789abcdef";
    bool signed_value = type == 'd' || type == 'i';
    unsigned int base = type == 'o' ? 8 :
        (type == 'x' || type == 'X' || type == 'p') ? 16 : 10;
    s32 min_digits = field->precision;
    char *first = end;

    if (type == 'p')
        min_digits = 16;
    else if (!(field->flags & (PRINTF_LONGLONG | PRINTF_PTRSIZE))) {
        if (field->flags & PRINTF_SHORT)
            value = signed_value ? (u64)(s64)(s16)value : (u16)value;
        else
            value = signed_value ? (u64)(s64)(s32)value : (u32)value;
    }
    if (min_digits >= 0)
        field->flags &= ~PRINTF_ZERO;
    min_digits = min_digits < 0 ? 1 : min(min_digits, 512);

    if (signed_value) {
        if ((s64)value < 0) {
            value = -value;
            prefix[(*prefix_length)++] = '-';
        } else if (field->flags & PRINTF_PLUS) {
            prefix[(*prefix_length)++] = '+';
        } else if (field->flags & PRINTF_SPACE) {
            prefix[(*prefix_length)++] = ' ';
        }
    } else if (base == 16 && value && (field->flags & PRINTF_ALT)) {
        prefix[(*prefix_length)++] = '0';
        prefix[(*prefix_length)++] = type == 'x' ? 'x' : 'X';
    }
    while (value || min_digits > 0) {
        *--first = digits[value % base];
        value /= base;
        min_digits--;
    }
    if (base == 8 && (field->flags & PRINTF_ALT) &&
        (first == end || *first != '0'))
        *--first = '0';

    *text = first;
    *length = end - first;
}

static void whisky_printf_field(struct whisky_printf_output *out,
    struct whisky_printf_field *field, u8 type, u64 value)
{
    static const u16 wide_null[] = { '(', 'n', 'u', 'l', 'l', ')', 0 };
    char numeric[513], prefix[2], character;
    const char *text = (const char *)(unsigned long)value;
    u32 length = 0, prefix_length = 0;
    bool wide = field->flags & (PRINTF_WIDE | PRINTF_LONG);
    s32 pad;

    if ((type == 'C' || type == 'S') && !(field->flags & PRINTF_SHORT))
        wide = true;
    switch (type) {
    case 'c':
    case 'C':
        character = wide ? whisky_nt_cp1250_encode((u16)value) : (u8)value;
        text = &character;
        length = 1;
        wide = false;
        break;
    case 'Z': {
        struct whisky_nt_kernel_unicode_string string;

        wide = field->flags & PRINTF_WIDE;
        if (text && copy_from_kernel_nofault(&string, text, sizeof(string))) {
            out->result = PRINTF_ACCESS_FAULT;
            return;
        }
        if (!text || !string.buffer) {
            text = "(null)";
            length = 6;
            wide = false;
        } else {
            text = (const char *)string.buffer;
            length = string.length;
            if (length > string.maximum_length ||
                (wide && ((length | (unsigned long)text) & 1))) {
                out->result = PRINTF_INVALID;
                return;
            }
            if (wide)
                length /= sizeof(u16);
        }
        break;
    }
    case 's':
    case 'S': {
        u32 limit = field->precision < 0 ? INT_MAX : field->precision;

        if (!text)
            text = wide ? (const char *)wide_null : "(null)";
        while (length < limit && out->result == PRINTF_OK) {
            u16 unit = wide ? whisky_printf_wchar(out, text + length * sizeof(u16)) :
                whisky_printf_byte(out, text + length);

            if (!unit)
                break;
            length++;
        }
        break;
    }
    default:
        whisky_printf_number(field, type, value, numeric + sizeof(numeric),
                             &text, &length, prefix, &prefix_length);
        wide = false;
        break;
    }

    pad = (s32)((u32)field->width - length - prefix_length);
    if (!(field->flags & (PRINTF_LEFT | PRINTF_ZERO)))
        whisky_printf_pad(out, pad, ' ');
    for (u32 i = 0; i < prefix_length; ++i)
        whisky_printf_emit(out, prefix[i]);
    if ((field->flags & (PRINTF_LEFT | PRINTF_ZERO)) == PRINTF_ZERO)
        whisky_printf_pad(out, pad, '0');
    for (u32 i = 0; i < length && out->result == PRINTF_OK; ++i) {
        u8 byte = wide ?
            whisky_nt_cp1250_encode(whisky_printf_wchar(out, text + i * sizeof(u16))) :
            whisky_printf_byte(out, text + i);

        whisky_printf_emit(out, byte);
    }
    if (field->flags & PRINTF_LEFT)
        whisky_printf_pad(out, pad, ' ');
}

static bool whisky_printf_argument(struct whisky_printf_output *out,
    const u8 **arguments, u64 *value)
{
    if (whisky_nt_ms_va_slot(arguments, value))
        return true;
    out->result = PRINTF_ACCESS_FAULT;
    return false;
}

static void whisky_printf_conversion(struct whisky_printf_output *out,
    const char **format, const u8 **arguments)
{
    static const char flag_chars[] = "+ -0";
    struct whisky_printf_field field = { .precision = -1 };
    enum whisky_printf_state state = PRINTF_PERCENT;
    u64 value;

    while (out->result == PRINTF_OK) {
        u8 byte = whisky_printf_byte(out, (*format)++);
        s32 *number;

        if (out->result != PRINTF_OK)
            return;
        state = whisky_printf_transition(state, byte);
        switch (state) {
        case PRINTF_TEXT:
            whisky_printf_emit(out, byte);
            return;
        case PRINTF_FLAGS:
            if (byte == '#')
                field.flags |= PRINTF_ALT;
            else
                field.flags |= BIT(strchr(flag_chars, byte) - flag_chars);
            break;
        case PRINTF_DOT:
            field.precision = 0;
            break;
        case PRINTF_WIDTH:
        case PRINTF_PRECISION:
            number = state == PRINTF_WIDTH ? &field.width : &field.precision;
            if (byte == '*') {
                if (!whisky_printf_argument(out, arguments, &value))
                    return;
                *number = (s32)value;
                if (state == PRINTF_WIDTH && *number < 0) {
                    field.flags |= PRINTF_LEFT;
                    *number = (s32)(0U - (u32)*number);
                } else if (*number < 0) {
                    *number = -1;
                }
            } else {
                *number = (s32)((u32)*number * 10U + (byte - '0'));
            }
            break;
        case PRINTF_SIZE:
            if (!whisky_printf_size(out, format, &field, byte))
                return;
            break;
        case PRINTF_TYPE:
            if (whisky_printf_argument(out, arguments, &value))
                whisky_printf_field(out, &field, byte, value);
            return;
        default:
            out->result = PRINTF_INVALID;
            return;
        }
    }
}

static int whisky_nt_vsprintf_s_impl(char *buffer, size_t count,
    const char *format, const u8 *arguments, bool *fault)
{
    struct whisky_printf_output out = { .next = buffer, .remaining = count };
    const char zero = 0;
    int length;

    if (!buffer || !count || !format)
        return -1;
    if (count > INT_MAX) {
        /* Do not interpret SIZE_MAX as a writable range. */
        *fault = whisky_copy_to_kernel_nofault(buffer, &zero, sizeof(zero));
        return -1;
    }
    while (out.result == PRINTF_OK) {
        u8 byte = whisky_printf_byte(&out, format++);

        if (!byte)
            break;
        if (byte == '%')
            whisky_printf_conversion(&out, &format, &arguments);
        else
            whisky_printf_emit(&out, byte);
    }
    length = count - out.remaining;
    if (out.result != PRINTF_ACCESS_FAULT &&
        whisky_copy_to_kernel_nofault(buffer + count - 1, &zero, sizeof(zero)))
        out.result = PRINTF_ACCESS_FAULT;
    if (out.result == PRINTF_OK)
        whisky_printf_emit(&out, 0);
    if ((out.result == PRINTF_INVALID || out.result == PRINTF_FULL) &&
        whisky_copy_to_kernel_nofault(buffer, &zero, sizeof(zero)))
        out.result = PRINTF_ACCESS_FAULT;

    *fault = out.result == PRINTF_ACCESS_FAULT;
    return out.result == PRINTF_OK ? length : -1;
}

static int WHISKY_NT_MS_ABI whisky_nt_vsprintf_s(
    char *buffer, size_t count, const char *format, const char *arguments)
{
    bool fault = false;
    int result;

    whisky_nt_xstate_suspend();
    result = whisky_nt_vsprintf_s_impl(buffer, count, format,
                                      (const u8 *)arguments, &fault);
    whisky_nt_xstate_resume();
    if (fault)
        whisky_seh_ExRaiseStatus(WHISKY_NT_STATUS_ACCESS_VIOLATION);
    return result;
}

static int WHISKY_NT_MS_ABI whisky_nt_sprintf_s(
    char *buffer, size_t count, const char *format, ...)
{
    __builtin_ms_va_list arguments;
    int result;

    __builtin_ms_va_start(arguments, format);
    result = whisky_nt_vsprintf_s(buffer, count, format, arguments);
    __builtin_ms_va_end(arguments);
    return result;
}

#endif
