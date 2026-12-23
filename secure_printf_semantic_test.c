/* SPDX-License-Identifier: GPL-2.0 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

__declspec(dllimport) int sprintf_s(char *, size_t, const char *, ...);
__declspec(dllimport) int vsprintf_s(char *, size_t, const char *, va_list);

struct counted_string {
    uint16_t length;
    uint16_t maximum_length;
    const void *buffer;
};

struct driver_prefix {
    uint8_t reserved[0x68];
    void (*unload)(void *);
};

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile exit_callback)(void *) = unload;

static int formatv(char *buffer, size_t count, const char *format, ...)
{
    va_list arguments;
    int result;

    va_start(arguments, format);
    result = vsprintf_s(buffer, count, format, arguments);
    va_end(arguments);
    return result;
}

static int matches(const char *actual, int count, const char *expected)
{
    unsigned int length = 0;

    while (expected[length]) {
        if (actual[length] != expected[length])
            return 0;
        ++length;
    }
    return count == (int)length && actual[length] == 0;
}

static int32_t fail(unsigned int step)
{
    return (int32_t)(0xc0030300U + step);
}

int32_t DriverEntry(void *driver, void *path)
{
    static const uint16_t polish[] = { 0x0104, 0x2009, 0x20ac, 0x2603, 0 };
    static const char embedded_nul[] = { 'A', 0, 'B' };
    const struct counted_string ansi = { 3, 3, embedded_nul };
    const struct counted_string unicode = { 6, 8, polish };
    const struct counted_string bad_length = { 3, 2, embedded_nul };
    const struct counted_string odd_unicode = { 3, 4, polish };
    char output[600];
    unsigned int unchanged = 37;
    int count;

    (void)path;
    ((struct driver_prefix *)driver)->unload = exit_callback;

    count = sprintf_s(output, sizeof(output), "%+06d|%#08x|%#.0o|%.0u|%%",
                      -27, 0xa5U, 0U, 0U);
    if (!matches(output, count, "-00027|0x0000a5|0||%"))
        return fail(1);

    count = formatv(output, sizeof(output), "%*.*s|%I64d|%lu|%I32x|%p|%hhd",
                    -7, 3, "abcdef", INT64_MIN, 0xabcdef01UL,
                    0x1234U, (void *)(uintptr_t)0xabc123, 0xff);
    if (!matches(output, count,
                 "abc    |-9223372036854775808|2882400001|1234|0000000000ABC123|255"))
        return fail(2);

    count = sprintf_s(output, sizeof(output), "%4.3S|%wc|%wZ|%s|%Z|%S",
                      polish, 0x0104, &unicode, (const char *)0,
                      (const struct counted_string *)0,
                      (const uint16_t *)0);
    if (!matches(output, count,
                 " \xa5 \x80|\xa5|\xa5 \x80|(null)|(null)|(null)"))
        return fail(3);

    count = sprintf_s(output, sizeof(output), "%Z!", &ansi);
    if (count != 4 || output[0] != 'A' || output[1] ||
        output[2] != 'B' || output[3] != '!' || output[4])
        return fail(4);

    count = sprintf_s(output, sizeof(output), "%.600u", 7U);
    if (count != 512 || output[511] != '7' || output[512])
        return fail(5);
    for (unsigned int i = 0; i < 511; ++i)
        if (output[i] != '0')
            return fail(6);

    output[0] = output[1] = output[2] = output[3] = output[4] = '~';
    count = sprintf_s(output, 4, "abcd");
    if (count != -1 || output[0] || output[1] != 'b' ||
        output[2] != 'c' || output[3] || output[4] != '~')
        return fail(7);

    output[0] = output[1] = output[2] = output[3] = output[4] = '~';
    count = formatv(output, 4, "ab%n", &unchanged);
    if (count != -1 || unchanged != 37 || output[0] || output[1] != 'b' ||
        output[2] != '~' || output[3] || output[4] != '~')
        return fail(8);

    output[0] = '~';
    output[1] = '~';
    if (sprintf_s(output, 0, "x") != -1 || output[0] != '~' ||
        sprintf_s(output, 1, (const char *)0) != -1 || output[0] != '~' ||
        sprintf_s((char *)0, 1, "x") != -1 ||
        sprintf_s(output, 1, "") || output[0] || output[1] != '~')
        return fail(9);

    if (sprintf_s(output, sizeof(output), "%Z", &bad_length) != -1 ||
        sprintf_s(output, sizeof(output), "%wZ", &odd_unicode) != -1 ||
        sprintf_s(output, sizeof(output), "%f") != -1 ||
        sprintf_s(output, sizeof(output), "trailing %") != -1)
        return fail(10);

    return 0;
}
