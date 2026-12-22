// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef int32_t NTSTATUS;

struct sid {
    uint8_t revision;
    uint8_t subauthority_count;
    uint8_t identifier_authority[6];
    uint32_t subauthority[255];
};

__declspec(dllimport) NTSTATUS SeConvertStringSidToSid(
    const uint16_t *, struct sid **);
__declspec(dllimport) uint32_t RtlLengthSid(const struct sid *);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile relocation_anchor)(void *) = unload;

static void release_sid(struct sid *sid)
{
    if (sid)
        ExFreePoolWithTag(sid, 0);
}

static int valid_pdc_sid(void)
{
    static const uint16_t text[] =
        u"S-1-15-3-1024-1502825166-1963708345-2616377461-2562897074-"
        u"4192028372-3968301570-1997628692-1435953622";
    static const uint32_t expected[] = {
        3, 1024, 1502825166, 1963708345, 2616377461,
        2562897074, 4192028372, 3968301570, 1997628692, 1435953622,
    };
    struct sid *sid = 0;

    if (SeConvertStringSidToSid(text, &sid) != 0 || !sid)
        return 1;
    if (sid->revision != 1 || sid->subauthority_count != 10 ||
        sid->identifier_authority[5] != 15 || RtlLengthSid(sid) != 48) {
        release_sid(sid);
        return 2;
    }
    for (unsigned int index = 0; index < 10; ++index) {
        if (sid->subauthority[index] != expected[index]) {
            release_sid(sid);
            return 3;
        }
    }
    release_sid(sid);
    return 0;
}

static int number_boundaries(void)
{
    static const uint16_t text[] =
        u"S-2-281474976710655-0xffffffff";
    struct sid *sid = 0;

    if (SeConvertStringSidToSid(text, &sid) != 0 || !sid)
        return 1;
    if (sid->revision != 2 || sid->subauthority_count != 1 ||
        sid->identifier_authority[0] != 0xff ||
        sid->identifier_authority[5] != 0xff ||
        sid->subauthority[0] != UINT32_MAX) {
        release_sid(sid);
        return 2;
    }
    release_sid(sid);

    static const uint16_t hexadecimal[] = u"s-1-0x10-0x2a-0";
    if (SeConvertStringSidToSid(hexadecimal, &sid) != 0 || !sid)
        return 3;
    if (sid->revision != 1 || sid->subauthority_count != 2 ||
        sid->identifier_authority[5] != 16 ||
        sid->subauthority[0] != 42 || sid->subauthority[1] != 0) {
        release_sid(sid);
        return 4;
    }
    release_sid(sid);
    return 0;
}

static int alias_and_errors(void)
{
    static const uint16_t system_alias[] = u"SY";
    static const uint16_t malformed[] = u"S-1-5-";
    static const uint16_t authority_overflow[] =
        u"S-1-281474976710656-1";
    struct sid *sid = 0;

    if (SeConvertStringSidToSid(system_alias, &sid) != 0 || !sid)
        return 1;
    if (sid->revision != 1 || sid->subauthority_count != 1 ||
        sid->identifier_authority[5] != 5 || sid->subauthority[0] != 18) {
        release_sid(sid);
        return 2;
    }
    release_sid(sid);
    sid = 0;
    if ((uint32_t)SeConvertStringSidToSid(malformed, &sid) !=
            UINT32_C(0xc0000078) || sid)
        return 3;
    if ((uint32_t)SeConvertStringSidToSid(authority_overflow, &sid) !=
            UINT32_C(0xc0000078) || sid)
        return 4;
    sid = (struct sid *)(uintptr_t)1;
    if ((uint32_t)SeConvertStringSidToSid(0, &sid) !=
            UINT32_C(0xc000000d) || sid != (struct sid *)(uintptr_t)1)
        return 5;
    if ((uint32_t)SeConvertStringSidToSid(system_alias, 0) !=
        UINT32_C(0xc000000d))
        return 6;
    return 0;
}

static int component_count_overflow(void)
{
    uint16_t text[520];
    unsigned int length = 5;
    struct sid *sid = 0;

    text[0] = 'S';
    text[1] = '-';
    text[2] = '1';
    text[3] = '-';
    text[4] = '5';
    for (unsigned int index = 0; index < 256; ++index) {
        text[length++] = '-';
        text[length++] = '1';
    }
    text[length] = 0;
    return (uint32_t)SeConvertStringSidToSid(text, &sid) ==
                   UINT32_C(0xc0000095) && !sid ? 0 : 1;
}

NTSTATUS DriverEntry(void *driver, void *registry)
{
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    if (relocation_anchor != unload)
        return (NTSTATUS)UINT32_C(0xc0020914);
    int result = valid_pdc_sid();
    if (result)
        return (NTSTATUS)UINT32_C(0xc0020910);
    result = number_boundaries();
    if (result)
        return (NTSTATUS)UINT32_C(0xc0020911);
    result = alias_and_errors();
    if (result)
        return (NTSTATUS)(UINT32_C(0xc0020920) + result);
    result = component_count_overflow();
    if (result)
        return (NTSTATUS)UINT32_C(0xc0020913);
    return 0;
}
