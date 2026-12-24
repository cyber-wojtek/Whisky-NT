/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>

struct unicode_string {
    uint16_t length, maximum_length;
    uint32_t reserved;
    const uint16_t *buffer;
};
struct object_attributes {
    uint32_t length, reserved;
    void *root;
    struct unicode_string *name;
    uint32_t attributes, reserved2;
    void *security_descriptor, *security_qos;
};
struct handle_flags {
    uint8_t inherit, protect_from_close;
};
struct handle_information {
    uint32_t attributes, granted_access;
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
_Static_assert(sizeof(struct unicode_string) == 16, "UNICODE_STRING");
_Static_assert(sizeof(struct object_attributes) == 48, "OBJECT_ATTRIBUTES");
_Static_assert(sizeof(struct handle_flags) == 2, "OBJECT_HANDLE_FLAG_INFORMATION");
_Static_assert(sizeof(struct handle_information) == 8, "OBJECT_HANDLE_INFORMATION");
_Static_assert(sizeof(struct exception_record) == 152, "EXCEPTION_RECORD64");

__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) int32_t NtClose(void *);
__declspec(dllimport) int32_t ZwClose(void *);
__declspec(dllimport) int32_t ObSetHandleAttributes(void *, const struct handle_flags *, uint8_t);
__declspec(dllimport) void *MmGetSystemRoutineAddress(const struct unicode_string *);
__declspec(dllimport) int32_t ZwCreateDirectoryObject(void **, uint32_t, const struct object_attributes *);
__declspec(dllimport) int32_t ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, struct handle_information *);
__declspec(dllimport) intptr_t ObfDereferenceObject(void *);
__declspec(dllimport) void *MmGetSystemRoutineAddress(const struct unicode_string *);

static volatile unsigned fault_count;
static uintptr_t expected_fault;
static volatile uint8_t *mode_pointer;
static int32_t (*dynamic_close)(void *);
static int32_t (*dynamic_set_flags)(void *, const struct handle_flags *, uint8_t);

static void unload(void *driver)
{
    (void)driver;
}
static void (*volatile unload_pointer)(void *) = unload;

static int access_filter(struct exception_pointers *p)
{
    const struct exception_record *record = p->record;

    if (record->code != 0xc0000005 || record->flags || record->count != 2 ||
        record->information[0] || record->information[1] != expected_fault ||
        !record->address || *mode_pointer != 1)
        return 0;
    ++fault_count;
    return 1;
}

static int32_t new_directory(void **handle, uint32_t attributes)
{
    struct object_attributes object_attributes = {
        sizeof(object_attributes), 0, NULL, NULL, attributes, 0, NULL, NULL
    };

    return ZwCreateDirectoryObject(handle, 0xf000f, &object_attributes);
}

static int verify_flags(void *handle, uint32_t expected)
{
    struct handle_information information;
    void *object = NULL;
    int32_t status = ObReferenceObjectByHandle(handle, 0, NULL, 0,
                                               &object, &information);

    if (status || !object)
        return 1;
    ObfDereferenceObject(object);
    return information.attributes != expected;
}

static int32_t verify_close(void)
{
    const int32_t invalid = (int32_t)0xc0000008;
    const int32_t denied = (int32_t)0xc0000022;
    const int32_t protected = (int32_t)0xc0000235;
    struct handle_flags clear = {0, 0};
    struct handle_flags inherit = {0x80, 0};
    struct handle_flags both = {0x80, 0xff};
    void *handle = NULL;
    uint8_t original = *mode_pointer;
    int32_t result = 0;

    for (unsigned mode = 0; mode <= 1; ++mode) {
        *mode_pointer = mode;
        if (NtClose(NULL) != invalid || ZwClose(NULL) != invalid ||
            *mode_pointer != mode)
            return (int32_t)0xe01a0001;
        for (intptr_t pseudo = -7; pseudo < 0; ++pseudo) {
            int32_t expected = pseudo >= (mode ? -6 : -2) ? 0 : invalid;
            int32_t zw_expected = pseudo >= -2 ? 0 : invalid;

            if (NtClose((void *)pseudo) != expected ||
                dynamic_close((void *)pseudo) != expected ||
                ZwClose((void *)pseudo) != zw_expected || *mode_pointer != mode)
                return (int32_t)0xe01a0002;
        }
    }
    for (unsigned kernel_handle = 0; kernel_handle <= 1; ++kernel_handle) {
        *mode_pointer = original;
        if (new_directory(&handle, kernel_handle ? 0x200 : 0))
            return (int32_t)0xe01a0003;
        *mode_pointer = 1;
        if (dynamic_set_flags(handle, &clear, 0) || *mode_pointer != 1 ||
            ObSetHandleAttributes((void *)(uintptr_t)0x1234,
                (const struct handle_flags *)(uintptr_t)1, 0) != denied)
            return (int32_t)0xe01a0004;
        if (kernel_handle &&
            (NtClose(handle) != invalid ||
             dynamic_set_flags(handle, &both, 1) != denied ||
             verify_flags(handle, 0)))
            return (int32_t)0xe01a0005;
        if (ObSetHandleAttributes(handle, &inherit, 0) ||
            verify_flags(handle, 2) ||
            ObSetHandleAttributes(handle, &both, 0) ||
            verify_flags(handle, 3))
            return (int32_t)0xe01a0006;
        if (!kernel_handle &&
            (NtClose(handle) != protected || dynamic_close(handle) != protected ||
             verify_flags(handle, 3)))
            return (int32_t)0xe01a0007;
        for (uintptr_t bad = 0; bad <= 1; ++bad) {
            expected_fault = bad;
            __try {
                ObSetHandleAttributes(handle,
                    (const struct handle_flags *)bad, 0);
            } __except(access_filter(_exception_info())) {
            }
            if (verify_flags(handle, 3) || *mode_pointer != 1)
                return (int32_t)0xe01a0008;
        }
        if (ObSetHandleAttributes(handle, &clear, 0) ||
            verify_flags(handle, 0) || *mode_pointer != 1)
            return (int32_t)0xe01a0009;
        if (kernel_handle) {
            if (ZwClose(handle) || *mode_pointer != 1)
                return (int32_t)0xe01a000a;
        } else if (NtClose((void *)((uintptr_t)handle | 3)) || *mode_pointer != 1) {
            return (int32_t)0xe01a000b;
        }
        *mode_pointer = original;
        if (ZwClose(handle) != invalid ||
            ObSetHandleAttributes(handle, &clear, 0) != denied)
            return (int32_t)0xe01a000c;
    }
    *mode_pointer = original;
    if (fault_count != 4)
        result = (int32_t)0xe01a000d;
    return result;
}

int32_t DriverEntry(void *driver, const struct unicode_string *path)
{
    struct unicode_string close_name = {14, 16, 0, u"NtClose"};
    int32_t status;

    (void)path;
    *(void **)((unsigned char *)driver + 0x68) = unload_pointer;
    mode_pointer = (unsigned char *)KeGetCurrentThread() + 0x232;
    uint8_t original = *mode_pointer;
    dynamic_close = MmGetSystemRoutineAddress(&close_name);
    dynamic_set_flags = ObSetHandleAttributes;
    if (!dynamic_close || !dynamic_set_flags)
        return (int32_t)0xe01a0101;
#ifdef WHISKY_TEST_PROTECTED_CLOSE_FATAL
    struct handle_flags flags = {0, 1};
    void *handle = NULL;

#ifdef WHISKY_TEST_FATAL_KERNEL_HANDLE
    const uint32_t attributes = 0x200;
#else
    const uint32_t attributes = 0;
#endif
    if (new_directory(&handle, attributes) ||
        ObSetHandleAttributes(handle, &flags, 0))
        return (int32_t)0xe01a0102;
#ifdef WHISKY_TEST_FATAL_ZW_CLOSE
    *mode_pointer = 1;
    ZwClose(handle);
#else
    *mode_pointer = 0;
    NtClose(handle);
#endif
    return (int32_t)0xe01a0103;
#else
    status = verify_close();
    *mode_pointer = original;
    return status;
#endif
}
