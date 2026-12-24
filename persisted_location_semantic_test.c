/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>
#ifndef PERSISTED_CACHE_TEST
#define PERSISTED_CACHE_TEST 0
#endif
struct unicode_string {
    uint16_t length, maximum_length;
    uint32_t padding;
    const uint16_t *buffer;
};
struct object_attributes {
    uint32_t length, padding;
    uintptr_t root;
    struct unicode_string *name;
    uint32_t attributes, padding2;
    void *security_descriptor, *security_qos;
};
struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};
__declspec(dllimport) uint32_t RtlGetPersistedStateLocation(
    const uint16_t *, const uint16_t *, const uint16_t *, uint32_t, void *,
    uint32_t, uint32_t *);
__declspec(dllimport) uint32_t ZwCreateKey(uintptr_t *, uint32_t,
                                           const struct object_attributes *,
                                           uint32_t, void *, uint32_t,
                                           uint32_t *);
__declspec(dllimport) uint32_t ZwSetValueKey(uintptr_t,
                                             const struct unicode_string *,
                                             uint32_t, uint32_t, const void *,
                                             uint32_t);
__declspec(dllimport) uint32_t ZwDeleteKey(uintptr_t);
__declspec(dllimport) uint32_t ZwClose(uintptr_t);
static const uint16_t key_path[] =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\StateSeparation"
    u"\\RedirectionMap\\Keys\\WhiskyLocationTest";
static const uint16_t file_path[] =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\StateSeparation"
    u"\\RedirectionMap\\Files\\WhiskyLocationTest";
static const uint16_t redirected[] = u"\\Registry\\Machine\\WhiskyRedirected";
static const uint16_t fallback[] = u"\\Registry\\Machine\\WhiskyAbsentDefault";
static const uint16_t source[] = u"WhiskyLocationTest";
static volatile unsigned faults, expected_write;
static volatile uintptr_t expected_address;
static int filter(struct exception_pointers *pointers) {
    const struct exception_record *record = pointers->record;
    if (record->code != 0xc0000005 || record->count != 2 ||
        record->information[0] != expected_write ||
        record->information[1] != expected_address)
        return 0;
    ++faults;
    return 1;
}
static void unload(void *driver) { (void)driver; }
static void (*volatile unload_pointer)(void *) = unload;
static uint16_t length(const uint16_t *text) {
    uint16_t characters = 0;
    while (text[characters])
        ++characters;
    return characters * 2;
}
static uint32_t create_path(const uint16_t *path, uintptr_t *output) {
    struct unicode_string name = {0, length(path) + 2, 0, path};
    struct object_attributes attributes = {
        sizeof(attributes), 0, 0, &name, 0x240, 0, 0, 0};
    uint32_t status;
    uintptr_t key = 0;
    for (unsigned index = 1;; ++index) {
        if (path[index] && path[index] != '\\')
            continue;
        name.length = index * 2;
        status = ZwCreateKey(&key, 0xf003f, &attributes, 0, 0, 0, 0);
        if ((int32_t)status < 0)
            return status;
        if (!path[index]) {
            *output = key;
            return 0;
        }
        ZwClose(key);
    }
}
static uint32_t set_value(uintptr_t key, const uint16_t *label, uint32_t type,
                          const void *data, uint32_t bytes) {
    struct unicode_string name = {length(label), length(label) + 2, 0, label};
    return ZwSetValueKey(key, &name, 0, type, data, bytes);
}
static int equal(const uint16_t *first, const uint16_t *second) {
    while (*first && *first == *second) {
        ++first;
        ++second;
    }
    return *first == *second;
}
static uint32_t exercise(uintptr_t key, uintptr_t file) {
    uint16_t output[128];
    uint32_t required, status;
    for (unsigned index = 0; index < 128; ++index)
        output[index] = 0xa55a;
    required = 0x12345678;
    if (RtlGetPersistedStateLocation((void *)1, (void *)1, (void *)1, 2,
                                     (void *)1, UINT32_MAX,
                                     &required) != 0xc00000f1 ||
        required != 0x12345678)
        return 1;
    if (PERSISTED_CACHE_TEST) {
        if (RtlGetPersistedStateLocation((void *)1, (void *)1, fallback, 1,
                                         output, sizeof(output), &required) ||
            !equal(output, fallback) || required != sizeof(fallback))
            return 2;
        return 0;
    }
    if (RtlGetPersistedStateLocation(source, 0, fallback, 0, output,
                                     sizeof(output), &required) != 0xc0000034 ||
        required != 0x12345678 || output[0] != 0xa55a)
        return 3;
    if (set_value(key, u"TargetNtPath", 1, redirected, sizeof(redirected)) ||
        set_value(file, u"TargetNtPath", 1, u"\\Device\\WhiskyFile", 38))
        return 4;
    if (RtlGetPersistedStateLocation(source, 0, fallback, 0, 0, 0, &required) !=
            0x80000005 ||
        required != sizeof(redirected))
        return 5;
    if (RtlGetPersistedStateLocation(source, 0, fallback, 0, output,
                                     sizeof(output), &required) ||
        required != sizeof(redirected) || !equal(output, redirected) ||
        output[required / 2] != 0xa55a)
        return 6;
    if (RtlGetPersistedStateLocation(source, 0, 0, 1, output, sizeof(output),
                                     &required) ||
        !equal(output, u"\\Device\\WhiskyFile"))
        return 7;
    if (RtlGetPersistedStateLocation(u"MissingWhiskySource", (void *)1,
                                     fallback, 0, 0, 0,
                                     &required) != 0x80000005 ||
        required != sizeof(fallback))
        return 8;
    if (RtlGetPersistedStateLocation(u"MissingWhiskySource", 0, fallback, 0,
                                     output, sizeof(output), 0) ||
        !equal(output, fallback))
        return 9;
    required = 0xfeedface;
    if (RtlGetPersistedStateLocation(u"MissingWhiskySource", 0, 0, 0, output,
                                     sizeof(output), &required) != 0xc0000034 ||
        required != 0xfeedface)
        return 10;
    if (RtlGetPersistedStateLocation(source, u"MissingCustom", fallback, 0,
                                     output, sizeof(output),
                                     &required) != 0xc0000034 ||
        required != 0xfeedface)
        return 11;
    if (set_value(key, u"Custom", 1, u"AB", 4))
        return 12;
    if (RtlGetPersistedStateLocation(source, u"Custom", 0, 0, output, 4,
                                     &required) != 0x80000005 ||
        required != 6)
        return 13;
    if (RtlGetPersistedStateLocation(source, u"Custom", 0, 0, output, 6,
                                     &required) ||
        required != 6 || !equal(output, u"AB"))
        return 14;
    if (set_value(key, u"Custom", 3, redirected, sizeof(redirected)))
        return 15;
    required = 0xfeedface;
    if (RtlGetPersistedStateLocation(source, u"Custom", 0, 0, output,
                                     sizeof(output), &required) != 0xc0000024 ||
        required != 0xfeedface)
        return 16;
    if (RtlGetPersistedStateLocation(source, u"Custom", 0, 0, 0, 0,
                                     &required) != 0x80000005 ||
        required != sizeof(redirected))
        return 17;
    if (RtlGetPersistedStateLocation(source, 0, 0, 0, output, UINT32_MAX,
                                     &required) != 0xc0000095)
        return 18;
    if (set_value(key, u"Custom", 1, 0, 0))
        return 19;
    if (RtlGetPersistedStateLocation(source, u"Custom", 0, 0, (void *)1, 0,
                                     &required) ||
        required)
        return 20;
    for (unsigned iteration = 0; iteration < 16; ++iteration) {
        expected_write = 0;
        expected_address = 1;
        __try {
            RtlGetPersistedStateLocation((void *)1, 0, 0, 0, output,
                                         sizeof(output), &required);
        } __except (filter(_exception_info())) {
        }
        expected_write = 1;
        expected_address = 1;
        __try {
            RtlGetPersistedStateLocation(source, 0, 0, 0, output,
                                         sizeof(output), (void *)1);
        } __except (filter(_exception_info())) {
        }
        expected_write = 1;
        expected_address = 0;
        __try {
            RtlGetPersistedStateLocation(source, 0, 0, 0, 0, sizeof(output),
                                         &required);
        } __except (filter(_exception_info())) {
        }
    }
    if (faults != 48 || required != sizeof(redirected))
        return 21;
    return 0;
}
uint32_t DriverEntry(void *driver, void *registry_path) {
    uintptr_t key = 0, file = 0;
    uint16_t output[128];
    uint32_t required, failure;
    (void)registry_path;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload_pointer;
    if (PERSISTED_CACHE_TEST) {
        uintptr_t parent = 0;
        if (create_path(u"\\Registry\\Machine\\System\\CurrentControlSet\\Contr"
                        u"ol\\StateSeparation\\RedirectionMap",
                        &parent))
            return 0xe051000f;
        ZwClose(parent);
    }
    if (PERSISTED_CACHE_TEST &&
        (RtlGetPersistedStateLocation((void *)1, (void *)1, fallback, 0, output,
                                      sizeof(output), &required) ||
         !equal(output, fallback)))
        return 0xe0510010;
    if (create_path(key_path, &key) || create_path(file_path, &file))
        return 0xe0510020;
    failure = exercise(key, file);
    ZwDeleteKey(file);
    ZwClose(file);
    ZwDeleteKey(key);
    ZwClose(key);
    return failure ? 0xe0510100 + failure : 0;
}
