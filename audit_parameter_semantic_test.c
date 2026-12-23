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
        { 6, 0, NULL, data_marker, &address_marker },
        { 1, 22, &string, data_marker, &string },
        { 3, 4, &scalar, scalar, &address_marker },
        { 4, 16, sid, data_marker, sid },
        { 5, 8, &wide, wide, &address_marker },
        { 8, 32, privileges, data_marker, privileges },
        { 8, 0, NULL, data_marker, NULL },
        { 11, 8, &scalar, (uintptr_t)&scalar, &address_marker },
        { 13, 16, guid, data_marker, guid },
        { 23, 28, ipv6, data_marker, ipv6 },
        { 28, 14, link, data_marker, link },
    };
    struct audit_parameters parameters;
    struct audit_parameter *entry = &parameters.entries[31];

    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)relocation_anchor;
    memset(&parameters, 0xa5, sizeof(parameters));
    for (unsigned int i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        entry->type = 0xffffffff;
        entry->length = 0xffffffff;
        entry->data[0] = entry->data[1] = data_marker;
        entry->address = &address_marker;
        if (SeSetAuditParameter(&parameters, cases[i].type, 31, cases[i].input) ||
            entry->type != cases[i].type || entry->length != cases[i].length ||
            entry->data[0] != cases[i].data || entry->data[1] != data_marker ||
            entry->address != cases[i].address || parameters.header[0] != 0xa5 ||
            parameters.entries[30].type != 0xa5a5a5a5U)
            return (NTSTATUS)(0xc0024300 + i);
    }
    if (SeSetAuditParameter(&parameters, 7, 31, &scalar) != (NTSTATUS)0xc0000002 ||
        SeSetAuditParameter(&parameters, 24, 31, &scalar) != (NTSTATUS)0xc000000d ||
        SeSetAuditParameter(&parameters, 36, 31, &scalar) != (NTSTATUS)0xc000000d ||
        SeSetAuditParameter(&parameters, 3, 32, &scalar) != (NTSTATUS)0xc000000d ||
        SeSetAuditParameter(NULL, 3, 0, &scalar) != (NTSTATUS)0xc000000d ||
        SeSetAuditParameter(&parameters, 3, 31, NULL) != (NTSTATUS)0xc0000005 ||
        entry->type != 28 || entry->length != 14 || entry->address != link)
        return (NTSTATUS)0xc0024310;
    memset(&parameters, 0, sizeof(parameters));
    parameters.header[0x12] = 8;
    if (SeReportSecurityEventWithSubCategory(1, &string, sid, &parameters, 100) !=
            (NTSTATUS)0xc000000d ||
        SeReportSecurityEventWithSubCategory(0, NULL, sid, &parameters, 100) !=
            (NTSTATUS)0xc000000d ||
        SeReportSecurityEventWithSubCategory(0, &string, sid, &parameters, 99) !=
            (NTSTATUS)0xc000000d ||
        SeReportSecurityEventWithSubCategory(0, &string, sid, &parameters, 159) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024311;
    parameters.header[8] = 29;
    if (SeReportSecurityEventWithSubCategory(0, &string, sid, &parameters, 100) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024312;
    parameters.header[8] = 28;
    if (SeReportSecurityEventWithSubCategory(0, &string, sid, &parameters, 100) ||
        SeReportSecurityEventWithSubCategory(0, &string, NULL, &parameters, 122))
        return (NTSTATUS)0xc0024313;
    parameters.header[0x12] = 0;
    if (SeReportSecurityEventWithSubCategory(0, &string, sid, &parameters, 100) !=
            (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0024314;
    SeAuditFipsCryptoSelftests(1, 0);
    SeAuditFipsCryptoSelftests(0, (NTSTATUS)0xc0000001);
    return 0;
}
