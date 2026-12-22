/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
struct unicode_string { uint16_t length, maximum_length; uint16_t *buffer; };
struct object_attributes {
    uint32_t length;
    void *root;
    struct unicode_string *name;
    uint32_t flags;
    void *security, *qos;
};
struct driver_object {
    int16_t type, size;
    void *device;
    uint32_t flags;
    void *start;
    uint32_t image_size;
    void *section, *extension;
    struct unicode_string name;
    void *hardware_database, *fast_io, *init, *start_io;
    void (*unload)(struct driver_object *);
    void *dispatch[28];
};
struct relative_sd {
    uint8_t revision, rm_control;
    uint16_t control;
    uint32_t owner, group, sacl, dacl;
};
struct acl { uint8_t revision, reserved; uint16_t size, count, reserved2; };
struct ace { uint8_t type, flags; uint16_t size; uint32_t mask; };
_Static_assert(sizeof(struct driver_object) == 0x150, "DRIVER_OBJECT ABI");
_Static_assert(sizeof(struct object_attributes) == 0x30, "OBJECT_ATTRIBUTES ABI");

__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) NTSTATUS ObSetSecurityObjectByPointer(void *, uint32_t, const void *);
__declspec(dllimport) NTSTATUS ObGetObjectSecurity(void *, void **, uint8_t *);
__declspec(dllimport) void ObReleaseObjectSecurity(void *, uint8_t);
__declspec(dllimport) NTSTATUS SeConvertStringSecurityDescriptorToSecurityDescriptor(const uint16_t *, uint32_t, void **, uint32_t *);
__declspec(dllimport) void ExFreePool(void *);
__declspec(dllimport) NTSTATUS ZwCreateDirectoryObject(void **, uint32_t, const struct object_attributes *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, void *);
__declspec(dllimport) void ObDereferenceObject(void *);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **, uint32_t, void *, void *, void *, void *, void *);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(void *, uint8_t, const int64_t *);

static void *volatile image_anchor = (void *)&image_anchor;
static void *test_device;
static void *allow_sd, *deny_sd;
static volatile uint32_t reader_failure;

static int bytes_equal(const void *left, const void *right, uint32_t size)
{
    const uint8_t *a = left, *b = right;
    for (uint32_t index = 0; index < size; ++index)
        if (a[index] != b[index]) return 0;
    return 1;
}
static uint32_t sid_length(const void *sid) { return 8 + ((const uint8_t *)sid)[1] * 4; }
static void *part(const struct relative_sd *sd, uint32_t offset)
{ return offset ? (uint8_t *)sd + offset : 0; }
static void unload(struct driver_object *driver) { (void)driver; }

static void reader(void *context)
{
    (void)context;
    for (uint32_t iteration = 0; iteration < 200; ++iteration) {
        struct relative_sd *sd = 0;
        uint8_t allocated = 0;
        NTSTATUS status = ObGetObjectSecurity(test_device, (void **)&sd, &allocated);
        if (status || !allocated || !sd || !sd->owner || !sd->group || !sd->dacl) {
            reader_failure = 1;
        } else {
            struct acl *dacl = part(sd, sd->dacl);
            if (dacl->count > 1) reader_failure = 2;
        }
        if (sd) ObReleaseObjectSecurity(sd, allocated);
    }
    PsTerminateSystemThread(0);
}

static NTSTATUS test_device_security(void *driver)
{
    struct relative_sd *initial = 0, *updated = 0, *invalid = 0;
    uint8_t initial_allocated = 0, updated_allocated = 0;
    uint8_t invalid_allocated = 1;
    void *thread = 0;
    NTSTATUS status;
    uint32_t failure = 0;

#define REQUIRE(condition, code) do { if (!(condition)) { failure = code; goto out; } } while (0)
    status = IoCreateDevice(driver, 0, 0, 0x3f, 0x100, 0, &test_device);
    REQUIRE(!status && test_device, 1);
    status = ObGetObjectSecurity(test_device, (void **)&initial, &initial_allocated);
    REQUIRE(!status && initial_allocated && initial && initial->owner && initial->group &&
            initial->dacl && initial->sacl, 2);
    {
        void *unchanged = (void *)(uintptr_t)0x12345678;

        status = ObGetObjectSecurity(test_device, &unchanged,
                                     (uint8_t *)(uintptr_t)1);
        REQUIRE(status == (NTSTATUS)0xc0000005U &&
                unchanged == (void *)(uintptr_t)0x12345678, 23);
    }
    status = ObGetObjectSecurity(test_device, (void **)(uintptr_t)1,
                                 &invalid_allocated);
    REQUIRE(status == (NTSTATUS)0xc0000005U && !invalid_allocated, 24);
    REQUIRE(((struct acl *)part(initial, initial->dacl))->count == 4, 3);
    REQUIRE(((struct ace *)((struct acl *)part(initial, initial->sacl) + 1))->mask == 1, 4);
    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(
        u"O:SYG:SYD:(A;;GA;;;SY)S:(ML;;NW;;;LW)", 1, &allow_sd, 0);
    REQUIRE(!status && allow_sd, 5);
    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(u"D:", 1, &deny_sd, 0);
    REQUIRE(!status && deny_sd, 6);
    status = ObSetSecurityObjectByPointer(test_device, 4, deny_sd);
    REQUIRE(!status, 7);
    status = ObGetObjectSecurity(test_device, (void **)&updated, &updated_allocated);
    REQUIRE(!status && updated_allocated && updated && updated->dacl, 8);
    REQUIRE(!((struct acl *)part(updated, updated->dacl))->count, 9);
    REQUIRE(bytes_equal(part(initial, initial->owner), part(updated, updated->owner),
                        sid_length(part(initial, initial->owner))), 10);
    REQUIRE(bytes_equal(part(initial, initial->group), part(updated, updated->group),
                        sid_length(part(initial, initial->group))), 11);
    REQUIRE(((struct acl *)part(initial, initial->dacl))->count == 4, 12);
    REQUIRE(!(*(uint32_t *)(*(uint8_t **)((uint8_t *)test_device + 0x138) + 0x20) & 0x800), 13);
    ObReleaseObjectSecurity(updated, updated_allocated); updated = 0;
    status = ObSetSecurityObjectByPointer(test_device, 0x1f, allow_sd);
    REQUIRE(!status, 14);
    REQUIRE(ObSetSecurityObjectByPointer(test_device, 2, deny_sd) == (NTSTATUS)0xc000005bU, 15);
    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(u"O:WDG:SYD:", 1, (void **)&invalid, 0);
    REQUIRE(!status, 16);
    REQUIRE(ObSetSecurityObjectByPointer(test_device, 1, invalid) == (NTSTATUS)0xc000005aU, 17);
    ExFreePool(invalid); invalid = 0;
    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(u"S:(ML;;0x8;;;LW)", 1, (void **)&invalid, 0);
    REQUIRE(!status, 18);
    REQUIRE(ObSetSecurityObjectByPointer(test_device, 0x10, invalid) == (NTSTATUS)0xc0000446U, 19);
    REQUIRE(ObSetSecurityObjectByPointer(test_device, 4, 0) == (NTSTATUS)0xc0000005U, 20);
    status = PsCreateSystemThread(&thread, 0x1fffff, 0, 0, 0, reader, 0);
    REQUIRE(!status && thread, 21);
    for (uint32_t iteration = 0; iteration < 100; ++iteration) {
        status = ObSetSecurityObjectByPointer(test_device, 4, iteration & 1 ? allow_sd : deny_sd);
        if (status) reader_failure = 3;
    }
    status = ZwWaitForSingleObject(thread, 0, 0);
    REQUIRE(!status && !reader_failure, 22);
out:
    if (thread) { ZwWaitForSingleObject(thread, 0, 0); ZwClose(thread); }
    if (invalid) ExFreePool(invalid);
    if (updated) ObReleaseObjectSecurity(updated, updated_allocated);
    if (initial) ObReleaseObjectSecurity(initial, initial_allocated);
    if (test_device) { IoDeleteDevice(test_device); test_device = 0; }
    if (allow_sd) { ExFreePool(allow_sd); allow_sd = 0; }
    if (deny_sd) { ExFreePool(deny_sd); deny_sd = 0; }
    return failure ? (NTSTATUS)(0xc0012100U + failure) : 0;
}

static NTSTATUS test_snapshot(void)
{
    void *descriptor = 0, *handle = 0, *object = 0;
    struct relative_sd *before = 0, *after = 0;
    struct object_attributes attributes = {.length = sizeof(attributes), .flags = 0x200};
    uint8_t before_allocated = 1, after_allocated = 1;
    NTSTATUS status;
    uint32_t failure = 0;

    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(u"O:SYG:SYD:(A;;GA;;;SY)", 1, &descriptor, 0);
    REQUIRE(!status, 31);
    attributes.security = descriptor;
    status = ZwCreateDirectoryObject(&handle, 0xf000f, &attributes);
    REQUIRE(!status && handle, 32);
    status = ObReferenceObjectByHandle(handle, 0, 0, 0, &object, 0);
    REQUIRE(!status && object, 33);
    status = ObGetObjectSecurity(object, (void **)&before, &before_allocated);
    REQUIRE(!status && before && !before_allocated && before->dacl, 34);
    status = ObSetSecurityObjectByPointer(object, 4, descriptor);
    REQUIRE(!status, 35);
    status = ObGetObjectSecurity(object, (void **)&after, &after_allocated);
    REQUIRE(!status && after && !after_allocated && after != before, 36);
    REQUIRE(((struct acl *)part(before, before->dacl))->count == 1, 37);
    ObDereferenceObject(object); object = 0;
    ZwClose(handle); handle = 0;
    REQUIRE(((struct acl *)part(before, before->dacl))->count == 1 &&
            ((struct acl *)part(after, after->dacl))->count == 1, 38);
out:
    if (object) ObDereferenceObject(object);
    if (handle) ZwClose(handle);
    if (before) ObReleaseObjectSecurity(before, before_allocated);
    if (after) ObReleaseObjectSecurity(after, after_allocated);
    if (descriptor) ExFreePool(descriptor);
    return failure ? (NTSTATUS)(0xc0012100U + failure) : 0;
}

NTSTATUS DriverEntry(struct driver_object *driver, void *registry)
{
    NTSTATUS status;
    (void)registry;
    if (image_anchor != (void *)&image_anchor) return (NTSTATUS)0xc00121ffU;
    status = test_device_security(driver);
    if (!status) status = test_snapshot();
    if (!status) driver->unload = unload;
    return status;
}
