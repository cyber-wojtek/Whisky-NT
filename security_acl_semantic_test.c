/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
void *memcpy(void *destination, const void *source, size_t length)
{
    unsigned char *out = destination;
    const unsigned char *in = source;
    for (size_t index = 0; index < length; ++index)
        out[index] = in[index];
    return destination;
}
void *memset(void *destination, int value, size_t length)
{
    unsigned char *out = destination;
    for (size_t index = 0; index < length; ++index)
        out[index] = value;
    return destination;
}
#else
#include <stdio.h>
#include <string.h>
#endif
#include "whisky_nt_security_acl.h"

struct test_ace {
    struct whisky_security_ace header;
    unsigned char sid[12];
};
struct test_acl {
    struct whisky_security_acl header;
    struct test_ace entries[256];
};

#define CHECK(condition, code) do { if (!(condition)) return (code); } while (0)

static void fill_acl(struct test_acl *acl, unsigned int marker)
{
    memset(acl, 0, sizeof(*acl));
    acl->header.revision = 4;
    acl->header.size = sizeof(*acl);
    acl->header.ace_count = 256;
    for (unsigned int type = 0; type < 256; ++type) {
        struct test_ace *ace = &acl->entries[type];

        ace->header.type = type;
        ace->header.size = sizeof(*ace);
        ace->header.mask = marker | type;
        ace->sid[0] = 1;
        ace->sid[1] = 1;
        ace->sid[7] = 5;
        ace->sid[8] = 18;
    }
}

static int test_merge(void)
{
    static const unsigned int categories[] = {8, 0x10, 0x80, 0x100, 0x20, 0x40};
    static const unsigned char audit_types[] = {2, 3, 7, 8, 13, 14, 15, 16};
    static const unsigned char special_types[] = {17, 20, 21, 18, 19};
    static struct test_acl old_acl, new_acl, output;
    const struct whisky_security_acl *sources[6];
    unsigned int required;

    fill_acl(&old_acl, 0x10000);
    fill_acl(&new_acl, 0x20000);
    for (unsigned int selection = 0; selection < 0x200; ++selection) {
        for (unsigned int category = 0; category < 6; ++category)
            sources[category] = selection & categories[category] ?
                &new_acl.header : &old_acl.header;
        memset(&output, 0xa5, sizeof(output));
        CHECK(whisky_nt_sacl_merge(sources, &output.header, 8, &required) ==
              0xc0000023U, 1);
        CHECK(output.header.revision == 0xa5 && output.entries[0].sid[0] == 0xa5, 2);
        CHECK(required == 8 + 13 * sizeof(struct test_ace), 3);
        CHECK(!whisky_nt_sacl_merge(sources, &output.header, sizeof(output), &required), 4);
        CHECK(output.header.ace_count == 13 && output.header.revision == 4, 5);
        for (unsigned int index = 0; index < 13; ++index) {
            unsigned char type = index < 8 ? audit_types[index] : special_types[index - 8];
            unsigned int category = index < 8 ? 0 : index - 7;
            const struct test_acl *expected = selection & categories[category] ? &new_acl : &old_acl;

            CHECK(output.entries[index].header.type == type, 6);
            CHECK(output.entries[index].header.mask == expected->entries[type].header.mask, 7);
            CHECK(output.entries[index].sid[8] == 18, 8);
        }
    }
    memset(sources, 0, sizeof(sources));
    CHECK(!whisky_nt_sacl_merge(sources, NULL, 0, &required) && !required, 9);
    old_acl.header.ace_count = 0;
    sources[0] = &old_acl.header;
    CHECK(!whisky_nt_sacl_merge(sources, &output.header, sizeof(output), &required), 10);
    CHECK(required == 8 && !output.header.ace_count, 11);
    sources[0] = NULL;
    sources[1] = &old_acl.header;
    CHECK(!whisky_nt_sacl_merge(sources, NULL, 0, &required) && !required, 12);
    old_acl.header.ace_count = 1;
    old_acl.entries[0].header.size = 0;
    CHECK(whisky_nt_sacl_merge(sources, &output.header, sizeof(output), &required) ==
          0xc0000077U, 13);
    return 0;
}

static int test_mapping(void)
{
    const unsigned int mapping[4] = {0x20001, 0x20002, 0x20004, 0xf0007};
    static struct test_acl acl;

    for (unsigned int flags = 0; flags < 256; ++flags) {
        fill_acl(&acl, 0);
        for (unsigned int type = 0; type < 256; ++type) {
            acl.entries[type].header.mask = 0xf1000100;
            acl.entries[type].header.flags = flags;
        }
        whisky_nt_security_map_acl(&acl.header, mapping);
        for (unsigned int type = 0; type < 256; ++type) {
            unsigned int expected = 0xf1000100;

            if ((type < 11 || type == 13 || type == 14) && !(flags & 8)) {
                unsigned int valid = type < 11 && (0x673U & (1U << type)) ?
                    mapping[3] : mapping[3] | 0x1000000;
                expected = (mapping[0] | mapping[1] | mapping[2] | mapping[3] |
                            0x01000100) & valid;
            }
            CHECK(acl.entries[type].header.mask == expected, 14);
            CHECK(acl.entries[type].header.flags == flags, 15);
        }
    }
    return 0;
}

static int run_tests(void)
{
    int status = test_merge();
    return status ? status : test_mapping();
}

#ifdef _WIN32
struct test_unicode_string {
    uint16_t length, maximum_length;
    uint16_t *buffer;
};
struct test_driver {
    int16_t type, size;
    void *device_object;
    uint32_t flags;
    void *driver_start;
    uint32_t driver_size;
    void *driver_section, *driver_extension;
    struct test_unicode_string driver_name;
    struct test_unicode_string *hardware_database;
    void *fast_io_dispatch, *driver_init, *driver_start_io;
    void (*driver_unload)(struct test_driver *);
    void *major_function[28];
};
_Static_assert(sizeof(struct test_driver) == 0x150, "DRIVER_OBJECT ABI");
static void *volatile image_anchor = (void *)&image_anchor;
static void unload(struct test_driver *driver) { (void)driver; }
long DriverEntry(struct test_driver *driver, void *registry)
{
    int status = run_tests();
    (void)registry;
    if (image_anchor != &image_anchor)
        return (long)0xc0012010U;
    if (status)
        return (long)(0xc0012000U + status);
    driver->driver_unload = unload;
    return 0;
}
#else
int main(void)
{
    int status = run_tests();
    if (status)
        fprintf(stderr, "security ACL failure %d\n", status);
    else
        puts("PASS security ACL category merge and generic normalization");
    return status;
}
#endif
