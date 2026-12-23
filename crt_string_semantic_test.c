/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>
__declspec(dllimport) char *_strupr(char *);
__declspec(dllimport) int strncpy_s(char *, size_t, const char *, size_t);
__declspec(dllimport) char *strtok_s(char *, const char *, char **);
__declspec(dllimport) uint64_t _strtoui64(const char *, char **, int);
static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_pointer)(void *) = unload;

static int check_copy(void)
{
    char output[8];
    static const struct {
        const char *source;
        size_t capacity, count;
        int status;
        unsigned char expected[8];
    } cases[] = {
        {0, 0, 0, 22, {'q', 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
        {0, 8, 0, 0, {0, 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
        {0, 8, 1, 22, {0, 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
        {"", 1, 99, 0, {0, 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
        {"ab", 8, 7, 0, {'a', 'b', 0, 'q', 'q', 'q', 'q', 'q'}},
        {"abcd", 8, 2, 0, {'a', 'b', 0, 'q', 'q', 'q', 'q', 'q'}},
        {"abcd", 4, 4, 34, {0, 'b', 'c', 'd', 'q', 'q', 'q', 'q'}},
        {"abcd", 4, 3, 0, {'a', 'b', 'c', 0, 'q', 'q', 'q', 'q'}},
        {"abcd", 4, SIZE_MAX, 80, {'a', 'b', 'c', 0, 'q', 'q', 'q', 'q'}},
        {"abc", 4, SIZE_MAX, 0, {'a', 'b', 'c', 0, 'q', 'q', 'q', 'q'}},
        {"a", 1, SIZE_MAX, 80, {0, 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
        {"a", 1, 1, 34, {0, 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
        {"", 1, SIZE_MAX, 0, {0, 'q', 'q', 'q', 'q', 'q', 'q', 'q'}},
    };
    if (strncpy_s(0, 0, 0, 0) || strncpy_s(0, 0, "a", 1) != 22 ||
        strncpy_s(0, 1, "a", 0) != 22 || strncpy_s(0, 8, "a", 1) != 22)
        return 1;
    for (unsigned index = 0; index < sizeof(cases) / sizeof(cases[0]);
         ++index) {
        for (unsigned byte = 0; byte < sizeof(output); ++byte)
            output[byte] = 'q';
        if (strncpy_s(output, cases[index].capacity, cases[index].source,
                      cases[index].count) != cases[index].status)
            return 2;
        for (unsigned byte = 0; byte < sizeof(output); ++byte)
            if ((unsigned char)output[byte] != cases[index].expected[byte])
                return 3;
    }
    return 0;
}

static int check_uppercase(void)
{
    unsigned char all[256];
    if (_strupr(0))
        return 1;
    for (unsigned index = 1; index < 256; ++index)
        all[index - 1] = index;
    all[255] = 0;
    if (_strupr((char *)all) != (char *)all)
        return 2;
    for (unsigned index = 1; index < 256; ++index) {
        unsigned expected = index >= 'a' && index <= 'z' ? index - 32 : index;
        if (all[index - 1] != expected)
            return 3;
    }
    return all[255] != 0 ? 4 : 0;
}

static int check_tokens(void)
{
    char text[] = "::one,two;;;three";
    char other[] = "a:b";
    char high[] = {(char)0x80, 'a', (char)0xff, 'b', 0};
    const char high_delimiters[] = {(char)0x80, (char)0xff, 0};
    char *context = (char *)(uintptr_t)1, *other_context = 0;
    char *token;
    if (strtok_s(text, 0, &context) || context != (char *)(uintptr_t)1 ||
        strtok_s(text, ":", 0))
        return 1;
    token = strtok_s(text, ":,", &context);
    if (token != text + 2 || token[0] != 'o' || token[1] != 'n' ||
        token[2] != 'e' || token[3] || context != text + 6)
        return 2;
    if (strtok_s(other, ":", &other_context) != other || other[1] ||
        other_context != other + 2)
        return 3;
    token = strtok_s(0, ";", &context);
    if (token != text + 6 || token[0] != 't' || token[1] != 'w' ||
        token[2] != 'o' || token[3] || context != text + 10)
        return 4;
    if (strtok_s(0, "", &other_context) != other + 2 ||
        other_context != other + 3 || strtok_s(0, ":", &other_context) ||
        other_context != other + 3)
        return 5;
    if (strtok_s(0, ";", &context) != text + 12 || context != text + 17 ||
        strtok_s(0, ";", &context) || context != text + 17)
        return 6;
    context = 0;
    if (strtok_s(0, ":", &context) || context)
        return 7;
    if (strtok_s(high, high_delimiters, &context) != high + 1 || high[2] ||
        context != high + 3 ||
        strtok_s(0, high_delimiters, &context) != high + 3 ||
        context != high + 4)
        return 8;
    {
        char empty[] = "", delimiters_only[] = "::::";
        if (strtok_s(empty, ":", &context) || context != empty ||
            strtok_s(delimiters_only, ":", &context) ||
            context != delimiters_only + 4)
            return 9;
    }
    return 0;
}

static int check_unsigned(void)
{
    static const struct {
        const char *text;
        int base;
        uint64_t expected;
        unsigned end;
    } cases[] = {
        {"", 0, 0, 0},
        {"   ", 10, 0, 0},
        {"-", 10, 0, 0},
        {"+", 10, 0, 0},
        {"0", 0, 0, 1},
        {"09", 0, 0, 1},
        {"0777!", 0, 511, 4},
        {"-12x", 10, UINT64_MAX - 11, 3},
        {" \t\r\n\v\f+123z", 10, 123, 10},
        {"0x10!", 0, 16, 4},
        {"0XfF", 16, 255, 4},
        {"0x", 0, 0, 0},
        {"0xg", 16, 0, 0},
        {"0b11", 0, 0, 1},
        {"0x11", 36, 42805, 4},
        {"Zz!", 36, 1295, 2},
        {"10112", 2, 11, 4},
        {"18446744073709551615!", 10, UINT64_MAX, 20},
        {"18446744073709551616!", 10, UINT64_MAX, 20},
        {"-18446744073709551615", 10, 1, 21},
        {"-18446744073709551616", 10, 1, 21},
        {"fffffffffffffffffZ", 16, UINT64_MAX, 17},
        {"123", 1, 0, 0},
        {"123", 37, 0, 0},
        {"123", -1, 0, 0},
    };
    for (unsigned index = 0; index < sizeof(cases) / sizeof(cases[0]);
         ++index) {
        char *end = (char *)(uintptr_t)1;
        if (_strtoui64(cases[index].text, &end, cases[index].base) !=
                cases[index].expected ||
            end != cases[index].text + cases[index].end)
            return (int)index + 1;
        if (_strtoui64(cases[index].text, 0, cases[index].base) !=
            cases[index].expected)
            return 100 + (int)index;
    }
    for (unsigned base = 2; base <= 36; ++base) {
        char encoded[66];
        unsigned used = 0;
        uint64_t value = UINT64_MAX;
        do {
            unsigned digit = (unsigned)(value % base);
            encoded[used++] =
                (char)(digit < 10 ? '0' + digit : 'a' + digit - 10);
            value /= base;
        } while (value);
        for (unsigned index = 0; index < used / 2; ++index) {
            char tmp = encoded[index];
            encoded[index] = encoded[used - index - 1];
            encoded[used - index - 1] = tmp;
        }
        encoded[used] = 0;
        char *end = 0;
        if (_strtoui64(encoded, &end, (int)base) != UINT64_MAX ||
            end != encoded + used)
            return 200 + (int)base;
    }
    {
        char *end = (char *)(uintptr_t)1;
        const char high[] = {(char)0xa0, '1', 0};
        if (_strtoui64(0, &end, 0) || end || _strtoui64(high, &end, 10) ||
            end != high)
            return 300;
    }
    return 0;
}

#ifndef WHISKY_CRT_HOST_SMOKE
struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t parameter_count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};
static volatile unsigned fault_calls;
static volatile uintptr_t expected_fault_write;

static int fault_filter(struct exception_pointers *pointers)
{
    struct exception_record *record = pointers->record;
    if (record->code != 0xc0000005 || record->parameter_count != 2 ||
        record->flags || record->information[0] != expected_fault_write ||
        record->information[1] != 1 || !record->address)
        return 0;
    ++fault_calls;
    return 1;
}

static int check_faults(void)
{
    for (unsigned test = 0; test < 7; ++test) {
        char output[8] = "marker", text[] = "a,b";
        char *context = 0;
        unsigned before = fault_calls;
        expected_fault_write = test == 2 || test == 6;
        __try {
            switch (test) {
            case 0:
                _strupr((char *)(uintptr_t)1);
                break;
            case 1:
                strncpy_s(output, sizeof(output), (char *)(uintptr_t)1, 1);
                break;
            case 2:
                strncpy_s((char *)(uintptr_t)1, 2, "a", 1);
                break;
            case 3:
                strtok_s(text, (char *)(uintptr_t)1, &context);
                break;
            case 4:
                strtok_s(0, ",", (char **)(uintptr_t)1);
                break;
            case 5:
                _strtoui64((char *)(uintptr_t)1, &context, 10);
                break;
            case 6:
                _strtoui64("123", (char **)(uintptr_t)1, 10);
                break;
            }
        } __except (fault_filter(_exception_info())) {
        }
        if (fault_calls != before + 1 || output[0] != 'm' || output[1] != 'a')
            return (int)test + 1;
    }
    return 0;
}

static int nested_fault_filter(struct exception_pointers *pointers)
{
    if (check_faults())
        return 0;
    expected_fault_write = 0;
    return fault_filter(pointers);
}

static int check_nested_faults(void)
{
    unsigned before = fault_calls;

    expected_fault_write = 0;
    __try {
        _strupr((char *)(uintptr_t)1);
    } __except (nested_fault_filter(_exception_info())) {
    }
    return fault_calls == before + 8 ? 0 : 1;
}
#endif

int32_t DriverEntry(void *driver, void *registry)
{
    int result;
    (void)registry;
    if ((result = check_copy()))
        return (int32_t)(0xe0010b00U + result);
    if ((result = check_uppercase()))
        return (int32_t)(0xe0010b10U + result);
    if ((result = check_tokens()))
        return (int32_t)(0xe0010b20U + result);
    if ((result = check_unsigned()))
        return (int32_t)(0xe0010c00U + result);
#ifndef WHISKY_CRT_HOST_SMOKE
    /* More than 256 sequential raises must reuse retired import records. */
    for (unsigned iteration = 0; iteration < 40; ++iteration)
        if ((result = check_faults()))
            return (int32_t)(0xe0010d40U + result);
    if (check_nested_faults())
        return (int32_t)0xe0010d50U;
#endif
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload_pointer;
    return 0;
}
