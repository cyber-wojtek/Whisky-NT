/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>

typedef int32_t NTSTATUS;

struct audit_parameter {
    uint32_t type;
    uint32_t length;
    uint64_t data[2];
    const void *address;
};

struct audit_parameters {
    uint8_t header[0x18];
    struct audit_parameter entries[32];
};

__declspec(dllimport) NTSTATUS SeSetAuditParameter(
    struct audit_parameters *parameters, uint32_t type, uint32_t index,
    const void *value);
__declspec(dllimport) void *memset(void *, int, size_t);
__declspec(dllimport) NTSTATUS SeReportSecurityEventWithSubCategory(
    uint32_t, const void *, const void *, const struct audit_parameters *, uint32_t);
__declspec(dllimport) void SeAuditFipsCryptoSelftests(uint8_t, NTSTATUS);

struct guarded_parameters {
    uint64_t before;
    struct audit_parameters parameters;
    uint64_t after[4];
};

_Static_assert(offsetof(struct audit_parameters, entries) == 0x18, "entry offset");
_Static_assert(sizeof(struct audit_parameter) == 32, "entry stride");

static int unchanged(const void *memory, size_t size)
{
    const volatile uint8_t *bytes = memory;

    for (size_t i = 0; i < size; ++i)
        if (bytes[i] != 0xa5)
            return 0;
    return 1;
}

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = unload;

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    static const uint32_t scalar = 0x89abcdef;
    static const uint64_t wide = 0x0123456789abcdefULL;
    static const struct { uint16_t length, capacity; const uint16_t *buffer; }
        string = { 6, 8, u"ABC" };
    static const uint8_t sid[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0};
    static const uint32_t privileges[8] = { 2, 0, 6, 0, 2, 7, 0, 0 };
    static const uint32_t empty_privileges[2] = { 0, 0 };
    static const uint32_t overflow_privileges[2] = { (UINT32_MAX - 8U) / 12U + 1U, 0 };
    static const uint16_t ipv4[8] = { 2 };
    static const uint16_t unknown[8] = { 0xffff };
    static const uint8_t guid[16] = { 1, 2, 3, 4 };
    static const uint16_t ipv6[14] = { 23 };
    static const uint16_t link[7] = { 33 };
    static const uint8_t address_marker;
    static const uint64_t data_marker = 0xfedcba9876543210ULL;
    static const struct {
        uint32_t type, length;
        const void *input;
        uint64_t data;
        const void *address;
    } cases[] = {
        { 0, 0, NULL, data_marker, &address_marker },
        { 1, 22, &string, data_marker, &string },
        { 2, 22, &string, data_marker, &string },
        { 3, 4, &scalar, scalar, &address_marker },
        { 4, 16, sid, data_marker, sid },
        { 5, 8, &wide, wide, &address_marker },
        { 6, 0, NULL, data_marker, &address_marker },
        { 8, 32, privileges, data_marker, privileges },
        { 8, 8, empty_privileges, data_marker, empty_privileges },
        { 8, 0, NULL, data_marker, NULL },
        { 10, 4, &scalar, scalar, &address_marker },
        { 11, 8, &scalar, (uintptr_t)&scalar, &address_marker },
        { 11, 8, NULL, 0, &address_marker },
        { 12, 8, &wide, wide, &address_marker },
        { 13, 16, guid, data_marker, guid },
        { 13, 16, NULL, data_marker, NULL },
        { 14, 8, &wide, wide, &address_marker },
        { 15, 8, &wide, wide, &address_marker },
        { 18, 8, &wide, wide, &address_marker },
        { 21, 4, &scalar, scalar, &address_marker },
        { 22, 8, &wide, wide, &address_marker },
        { 23, 16, ipv4, data_marker, ipv4 },
        { 23, 28, ipv6, data_marker, ipv6 },
        { 23, 14, link, data_marker, link },
        { 23, 16, unknown, data_marker, unknown },
        { 26, 8, &wide, wide, &address_marker },
        { 27, 4, &scalar, scalar, &address_marker },
        { 28, 16, ipv4, data_marker, ipv4 },
        { 28, 28, ipv6, data_marker, ipv6 },
        { 28, 14, link, data_marker, link },
        { 28, 16, unknown, data_marker, unknown },
        { 34, 22, &string, data_marker, &string },
        { 35, 8, &wide, wide, &address_marker },
    };
    static const struct {
        uint32_t type, status;
    } rejected[] = {
        { 7, 0xc0000002 }, { 9, 0xc0000002 }, { 16, 0xc0000002 },
        { 17, 0xc0000002 }, { 19, 0xc0000002 }, { 20, 0xc0000002 },
        { 24, 0xc000000d }, { 25, 0xc000000d }, { 29, 0xc000000d },
        { 30, 0xc000000d }, { 31, 0xc000000d }, { 32, 0xc000000d },
        { 33, 0xc000000d }, { 36, 0xc000000d }, { UINT32_MAX, 0xc000000d },
    };
    /* Local safety checks beyond the target dispatch contract. */
    static const struct {
        uint32_t type, index;
        const void *input;
        uint32_t status;
    } guarded[] = {
        { 3, 32, &scalar, 0xc000000d },
        { 8, 31, overflow_privileges, 0xc000000d },
        { 1, 31, NULL, 0xc0000005 },
        { 3, 31, NULL, 0xc0000005 },
        { 4, 31, NULL, 0xc0000005 },
        { 5, 31, NULL, 0xc0000005 },
        { 23, 31, NULL, 0xc0000005 },
    };
    struct guarded_parameters block;
    struct audit_parameters *parameters = &block.parameters;

    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)relocation_anchor;
    for (unsigned int index = 0; index <= 31; index += 31) {
        struct audit_parameter *entry = &parameters->entries[index];
        size_t offset = offsetof(struct guarded_parameters, parameters.entries) +
                        index * sizeof(*entry);
        size_t end = offset + sizeof(*entry);

        for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
            memset(&block, 0xa5, sizeof(block));
            entry->type = entry->length = UINT32_MAX;
            entry->data[0] = entry->data[1] = data_marker;
            entry->address = &address_marker;
            if (SeSetAuditParameter(parameters, cases[i].type, index, cases[i].input) ||
                entry->type != cases[i].type || entry->length != cases[i].length ||
                entry->data[0] != cases[i].data || entry->data[1] != data_marker ||
                entry->address != cases[i].address || !unchanged(&block, offset) ||
                !unchanged((const uint8_t *)&block + end, sizeof(block) - end))
                return (NTSTATUS)((index ? 0xc0024480 : 0xc0024400) + i);
        }
    }
    memset(&block, 0xa5, sizeof(block));
    for (unsigned int i = 0; i < sizeof(rejected) / sizeof(*rejected); ++i) {
        if (SeSetAuditParameter(parameters, rejected[i].type, 31, &scalar) !=
                (NTSTATUS)rejected[i].status || !unchanged(&block, sizeof(block)))
            return (NTSTATUS)(0xc0024500 + i);
    }
    if (SeSetAuditParameter(NULL, 3, 0, &scalar) != (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024510;
    for (unsigned int i = 0; i < sizeof(guarded) / sizeof(*guarded); ++i) {
        if (SeSetAuditParameter(parameters, guarded[i].type, guarded[i].index,
                                guarded[i].input) != (NTSTATUS)guarded[i].status ||
            !unchanged(&block, sizeof(block)))
            return (NTSTATUS)(0xc0024520 + i);
    }
    memset(parameters, 0, sizeof(*parameters));
    parameters->header[0x12] = 8;
    if (SeReportSecurityEventWithSubCategory(1, &string, sid, parameters, 100) !=
            (NTSTATUS)0xc000000d ||
        SeReportSecurityEventWithSubCategory(0, NULL, sid, parameters, 100) !=
            (NTSTATUS)0xc000000d ||
        SeReportSecurityEventWithSubCategory(0, &string, sid, parameters, 99) !=
            (NTSTATUS)0xc000000d ||
        SeReportSecurityEventWithSubCategory(0, &string, sid, parameters, 159) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024311;
    parameters->header[8] = 29;
    if (SeReportSecurityEventWithSubCategory(0, &string, sid, parameters, 100) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024312;
    parameters->header[8] = 28;
    if (SeReportSecurityEventWithSubCategory(0, &string, sid, parameters, 100) ||
        SeReportSecurityEventWithSubCategory(0, &string, NULL, parameters, 122))
        return (NTSTATUS)0xc0024313;
    parameters->header[0x12] = 0;
    if (SeReportSecurityEventWithSubCategory(0, &string, sid, parameters, 100) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024314;
    SeAuditFipsCryptoSelftests(1, 0);
    SeAuditFipsCryptoSelftests(0, (NTSTATUS)0xc0000001);
    return 0;
}
