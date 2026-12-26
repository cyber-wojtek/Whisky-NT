/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
__declspec(dllimport) void *memset(void *, int, size_t);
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
struct absolute_sd {
    uint8_t revision, rm_control;
    uint16_t control;
    const void *owner, *group, *sacl, *dacl;
};
struct acl { uint8_t revision, reserved; uint16_t size, count, reserved2; };
struct ace { uint8_t type, flags; uint16_t size; uint32_t mask; };
__declspec(dllimport) NTSTATUS RtlAddProcessTrustLabelAce(
    struct acl *, uint32_t, uint32_t, const void *, uint8_t, uint32_t);
_Static_assert(sizeof(struct driver_object) == 0x150, "DRIVER_OBJECT ABI");
_Static_assert(sizeof(struct object_attributes) == 0x30, "OBJECT_ATTRIBUTES ABI");

__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) NTSTATUS ObSetSecurityObjectByPointer(void *, uint32_t, const void *);
__declspec(dllimport) NTSTATUS ObOpenObjectByPointer(
    void *, uint32_t, void *, uint32_t, void *, uint8_t, void **);
__declspec(dllimport) NTSTATUS ZwSetSecurityObject(void *, uint32_t, const void *);
__declspec(dllimport) NTSTATUS ObGetObjectSecurity(void *, void **, uint8_t *);
__declspec(dllimport) void ObReleaseObjectSecurity(void *, uint8_t);
__declspec(dllimport) NTSTATUS SeConvertStringSecurityDescriptorToSecurityDescriptor(const uint16_t *, uint32_t, void **, uint32_t *);
__declspec(dllimport) NTSTATUS SeDeassignSecurity(void **);
__declspec(dllimport) NTSTATUS SeAssignSecurity(
    const void *, const void *, void **, uint8_t, const void *, const uint32_t *, uint32_t);
__declspec(dllimport) void SeCaptureSubjectContext(void *);
__declspec(dllimport) void SeLockSubjectContext(void *);
__declspec(dllimport) void SeUnlockSubjectContext(void *);
__declspec(dllimport) void SeReleaseSubjectContext(void *);
__declspec(dllimport) const struct acl *SePublicDefaultDacl;
__declspec(dllimport) NTSTATUS SeCaptureSecurityDescriptor(
    const void *, uint8_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void SeReleaseSecurityDescriptor(void *, uint8_t, uint8_t);
__declspec(dllimport) uint8_t RtlValidRelativeSecurityDescriptor(const void *, uint32_t, uint32_t);
__declspec(dllimport) void ExFreePool(void *);
__declspec(dllimport) NTSTATUS ZwCreateDirectoryObject(void **, uint32_t, const struct object_attributes *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, void *);
__declspec(dllimport) void ObDereferenceObject(void *);
__declspec(dllimport) NTSTATUS PsCreateSystemThread(void **, uint32_t, void *, void *, void *, void *, void *);
__declspec(dllimport) void PsTerminateSystemThread(NTSTATUS);
__declspec(dllimport) NTSTATUS ZwWaitForSingleObject(void *, uint8_t, const int64_t *);
__declspec(dllimport) const uint32_t *IoGetFileObjectGenericMapping(void);
__declspec(dllimport) void *IoFileObjectType;
__declspec(dllimport) void *IoDeviceObjectType;
__declspec(dllimport) void RtlMapGenericMask(uint32_t *, const uint32_t *);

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

static NTSTATUS test_process_trust_ace(void)
{
    struct {
        struct acl acl;
        struct ace ace;
        uint8_t sid[16];
    } buffer = {0};
    uint8_t sid[16] = {1, 2, 0, 0, 0, 0, 0, 19, 0, 2, 0, 0, 0, 4};

    buffer.acl.revision = 2;
    buffer.acl.size = sizeof(buffer);
    if (RtlAddProcessTrustLabelAce(NULL, 4, 0, sid, 0x14, 1) != 0xc0000077U ||
        RtlAddProcessTrustLabelAce(&buffer.acl, 4, 0, NULL, 0x14, 1) != 0xc0000078U ||
        RtlAddProcessTrustLabelAce(&buffer.acl, 5, 0, sid, 0x14, 1) != 0xc0000059U ||
        RtlAddProcessTrustLabelAce(&buffer.acl, 4, 0, sid, 0x13, 1) != 0xc000000dU ||
        RtlAddProcessTrustLabelAce(&buffer.acl, 4, 0x20, sid, 0x14, 1) != 0xc000000dU ||
        RtlAddProcessTrustLabelAce(&buffer.acl, 4, 0, sid, 0x14, 1U << 24) != 0xc000000dU)
        return 0xc0012e01U;
    sid[9] = 0;
    if (RtlAddProcessTrustLabelAce(&buffer.acl, 4, 0, sid, 0x14, 1) != 0xc000000dU)
        return 0xc0012e02U;
    sid[9] = 2;
    if (buffer.acl.count || buffer.acl.revision != 2 ||
        RtlAddProcessTrustLabelAce(&buffer.acl, 4, 3, sid, 0x14, 0x1234) ||
        buffer.acl.count != 1 || buffer.acl.revision != 4 ||
        buffer.ace.type != 0x14 || buffer.ace.flags != 3 ||
        buffer.ace.size != 24 || buffer.ace.mask != 0x1234 ||
        !bytes_equal(buffer.sid, sid, sizeof(sid)))
        return 0xc0012e03U;
    if (RtlAddProcessTrustLabelAce(&buffer.acl, 4, 0, sid, 0x14, 0) != 0xc0000099U ||
        buffer.acl.count != 1)
        return 0xc0012e04U;
    return 0;
}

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
    void *thread = 0, *handle = 0, *referenced = 0;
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
    status = ObOpenObjectByPointer(test_device, 0x200, 0, 0x40000,
                                   IoDeviceObjectType, 0, &handle);
    REQUIRE(!status && (intptr_t)handle < 0, 25);
    {
        uint32_t info[2] = {0, 0};
        void *bad = (void *)(uintptr_t)1;

        status = ObReferenceObjectByHandle(handle, 0, IoDeviceObjectType, 0,
                                            &referenced, info);
        REQUIRE(!status && referenced == test_device && info[1] == 0x40000, 26);
        ObDereferenceObject(referenced); referenced = 0;
        status = ObOpenObjectByPointer(test_device, 0x200, 0, 1,
                                       IoFileObjectType, 0, &bad);
        REQUIRE(status == (NTSTATUS)0xc0000024U && !bad, 27);
    }
    REQUIRE(ZwSetSecurityObject(handle, 1, deny_sd) == (NTSTATUS)0xc0000079U, 28);
    REQUIRE(ZwSetSecurityObject(handle, 4, 0) == (NTSTATUS)0xc0000005U, 29);
    status = ZwSetSecurityObject(handle, 4, deny_sd);
    REQUIRE(!status, 7);
    {
        void *denied = (void *)(uintptr_t)1;

        status = ObOpenObjectByPointer(test_device, 0x600, 0, 1,
                                       IoDeviceObjectType, 0, &denied);
        REQUIRE(status == (NTSTATUS)0xc0000022U && !denied, 30);
    }
    {
        void *closed = handle;

        status = ZwClose(handle); handle = 0;
        REQUIRE(!status, 31);
        REQUIRE(ZwSetSecurityObject(closed, 4, deny_sd) == (NTSTATUS)0xc0000008U, 32);
    }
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
    if (referenced) ObDereferenceObject(referenced);
    if (handle) ZwClose(handle);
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

static NTSTATUS test_deassign_security(void)
{
    void *descriptor = NULL;
    NTSTATUS status;

    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(
        u"O:SYG:SYD:(A;;GA;;;SY)", 1, &descriptor, NULL);
    if (status || !descriptor)
        return (NTSTATUS)0xc0012143U;
    status = SeDeassignSecurity(&descriptor);
    if (status || descriptor) {
        if (status && descriptor)
            ExFreePool(descriptor);
        return (NTSTATUS)0xc0012144U;
    }
    if (SeDeassignSecurity(&descriptor) || descriptor)
        return (NTSTATUS)0xc0012145U;
    if (SeDeassignSecurity(NULL) != (NTSTATUS)0xc0000005U ||
        SeDeassignSecurity((void **)(uintptr_t)1) != (NTSTATUS)0xc0000005U)
        return (NTSTATUS)0xc0012146U;
    return 0;
}

static NTSTATUS test_capture_security(void)
{
    uint8_t owner[12] = {1, 1, 0, 0, 0, 0, 0, 5, 18};
    static const uint8_t group[16] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 1, 2};
    static const uint8_t sacl[8] = {2, 0, 8};
    static const uint8_t dacl[9] = {2, 0, 9, 0, 0, 0, 0, 0, 0x2c};
    const struct absolute_sd full = {1, 0xb1, 0x4014, owner, group, sacl, dacl};
    const struct absolute_sd null_dacl = {1, 0, 4, NULL, NULL, NULL, NULL};
    const struct absolute_sd invalid = {2, 0, 0, NULL, NULL, NULL, NULL};
    void *borrowed = NULL, *copy = NULL, *duplicate = NULL, *empty = NULL;
    struct relative_sd *relative;
    uint32_t failure = 0;

    REQUIRE(!SeCaptureSecurityDescriptor(NULL, 0, 1, 1, &borrowed) && !borrowed, 71);
    REQUIRE(!SeCaptureSecurityDescriptor(&invalid, 0, 1, 0, &borrowed) &&
            borrowed == &invalid, 72);
    SeReleaseSecurityDescriptor(borrowed, 0, 0);
    REQUIRE(SeCaptureSecurityDescriptor(&invalid, 0, 1, 1, &borrowed) ==
            (NTSTATUS)0xc0000058U && borrowed == &invalid, 73);
    REQUIRE(SeCaptureSecurityDescriptor(&full, 1, 1, 1, &borrowed) ==
            (NTSTATUS)0xc00000bbU && borrowed == &invalid, 74);
    REQUIRE(SeCaptureSecurityDescriptor(&full, 0, 1, 1, (void **)(uintptr_t)1) ==
            (NTSTATUS)0xc0000005U, 75);
    REQUIRE(!SeCaptureSecurityDescriptor(&full, 0, 1, 1, &copy) && copy, 76);
    relative = copy;
    REQUIRE(relative->revision == 1 && relative->rm_control == 0xb1 &&
            relative->control == 0xc014 && relative->sacl == 20 &&
            relative->dacl == 28 && relative->owner == 40 && relative->group == 52, 77);
    REQUIRE(bytes_equal(part(relative, relative->sacl), sacl, sizeof(sacl)) &&
            ((const struct acl *)part(relative, relative->dacl))->size == 12 &&
            ((const uint8_t *)copy)[36] == 0x2c && !((const uint8_t *)copy)[37] &&
            !((const uint8_t *)copy)[38] && !((const uint8_t *)copy)[39] &&
            bytes_equal(part(relative, relative->owner), owner, sizeof(owner)) &&
            bytes_equal(part(relative, relative->group), group, sizeof(group)), 78);
    owner[8] = 99;
    REQUIRE(((const uint8_t *)copy)[48] == 18, 79);
    REQUIRE(!SeCaptureSecurityDescriptor(copy, 0, 0x200, 1, &duplicate) &&
            duplicate && copy != duplicate && bytes_equal(copy, duplicate, 68), 80);
    REQUIRE(!SeCaptureSecurityDescriptor(&null_dacl, 0, 1, 1, &empty) && empty &&
            ((const struct relative_sd *)empty)->control == 0x8004 &&
            !((const struct relative_sd *)empty)->dacl, 81);
out:
    SeReleaseSecurityDescriptor(empty, 0, 1);
    SeReleaseSecurityDescriptor(duplicate, 0, 1);
    SeReleaseSecurityDescriptor(copy, 0, 1);
    return failure ? (NTSTATUS)(0xc0012100U + failure) : 0;
}

static NTSTATUS test_validate_relative_security(void)
{
    struct {
        struct relative_sd header;
        uint8_t owner[12];
        uint8_t group[12];
        struct acl acl;
        struct ace ace;
        uint8_t sid[12];
    } security;
    struct relative_sd *sd = &security.header;

    memset(&security, 0, sizeof(security));
    sd->revision = 1;
    sd->control = 0x8004;
    security.owner[0] = security.owner[1] = security.group[0] = security.group[1] = 1;
    security.owner[7] = security.group[7] = security.sid[7] = 5;
    security.owner[8] = security.sid[8] = 18;
    security.group[8] = 32;
    security.sid[0] = security.sid[1] = 1;
    security.acl.revision = 2;
    security.acl.size = 28;
    security.acl.count = 1;
    security.ace.size = 20;
    security.ace.mask = 1;
    if (RtlValidRelativeSecurityDescriptor(sd, 19, 0) ||
        !RtlValidRelativeSecurityDescriptor(sd, 20, 0) ||
        !RtlValidRelativeSecurityDescriptor(sd, 20, 0x0c) ||
        RtlValidRelativeSecurityDescriptor(sd, 20, 1) ||
        RtlValidRelativeSecurityDescriptor(sd, 20, 2))
        return (NTSTATUS)0xc0012152U;
    sd->owner = 20;
    security.owner[1] = 0;
    if (RtlValidRelativeSecurityDescriptor(sd, 28, 1) ||
        !RtlValidRelativeSecurityDescriptor(sd, 32, 1))
        return (NTSTATUS)0xc0012153U;
    security.owner[1] = 1;
    sd->owner = 21;
    if (RtlValidRelativeSecurityDescriptor(sd, sizeof(security), 1))
        return (NTSTATUS)0xc0012154U;
    sd->owner = 20;
    sd->group = 32;
    sd->dacl = 44;
    if (RtlValidRelativeSecurityDescriptor(sd, sizeof(security) - 1, 3) ||
        !RtlValidRelativeSecurityDescriptor(sd, sizeof(security), 3))
        return (NTSTATUS)0xc0012155U;
    security.acl.revision = 3;
    if (!RtlValidRelativeSecurityDescriptor(sd, sizeof(security), 3))
        return (NTSTATUS)0xc0012156U;
    security.acl.revision = 5;
    if (RtlValidRelativeSecurityDescriptor(sd, sizeof(security), 3))
        return (NTSTATUS)0xc0012157U;
    security.acl.revision = 2;
    security.sid[1] = 2;
    if (RtlValidRelativeSecurityDescriptor(sd, sizeof(security), 3))
        return (NTSTATUS)0xc0012158U;
    security.sid[1] = 1;
    security.ace.size = 18;
    if (RtlValidRelativeSecurityDescriptor(sd, sizeof(security), 3))
        return (NTSTATUS)0xc0012159U;
    sd->control = 0x8000;
    if (!RtlValidRelativeSecurityDescriptor(sd, 44, 3))
        return (NTSTATUS)0xc001215aU;
    sd->sacl = sd->dacl;
    sd->control = 0x8010;
    if (RtlValidRelativeSecurityDescriptor(sd, 44, 3))
        return (NTSTATUS)0xc001215bU;
    sd->sacl = 0;
    return RtlValidRelativeSecurityDescriptor(sd, 44, 3) ? 0 : (NTSTATUS)0xc001215cU;
}

static NTSTATUS test_validate_specialized_aces(void)
{
    static const struct {
        uint8_t revision;
        uint8_t words;
        uint8_t altered_word;
        uint32_t altered_value;
        uint32_t ace[13];
    } cases[] = {
        {3, 9, 2, 2, {0x00240004, 1, 1, 0x101, 0x05000000, 18,
                      0x101, 0x05000000, 32}},
        {4, 6, 2, 1, {0x00180005, 1, 0, 0x101, 0x05000000, 18}},
        {2, 13, 11, 2, {0x00340012, 0, 0x101, 0x05000000, 18,
                        20, 6, 0, 1, 24, 'N', 1, 0}},
        {2, 7, 5, 0, {0x001c0015, 0, 0x101, 0x05000000, 18, 0x78747261, 0}},
    };
    struct {
        struct relative_sd header;
        struct acl acl;
        uint32_t ace[13];
    } security = {
        .header = {1, 0, 0x8010, 0, 0, 20, 0},
        .acl = {0, 0, 0, 1, 0},
    };

    for (uint32_t index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        uint32_t length = sizeof(security.header) + sizeof(security.acl) +
                          cases[index].words * sizeof(security.ace[0]);

        security.acl.revision = cases[index].revision;
        security.acl.size = length - sizeof(security.header);
        for (uint32_t word = 0; word < cases[index].words; ++word)
            security.ace[word] = cases[index].ace[word];
        if (!RtlValidRelativeSecurityDescriptor(&security, length, 0))
            return (NTSTATUS)(0xc0012160U + index);
        security.ace[cases[index].altered_word] = cases[index].altered_value;
        if (RtlValidRelativeSecurityDescriptor(&security, length, 0))
            return (NTSTATUS)(0xc0012164U + index);
    }
    return 0;
}

static NTSTATUS test_assign_security(const uint32_t *mapping)
{
    static const uint32_t owner[] = {0x201, 0x05000000, 32, 544};
    static const uint32_t group[] = {0x101, 0x05000000, 18};
    static const uint32_t public_acl[] = {
        0x00480002, 3,
        0x00140000, 0x1200a0, 0x101, 0x01000000, 0,
        0x00140000, 0x1f01ff, 0x101, 0x05000000, 18,
        0x00180000, 0x1f01ff, 0x201, 0x05000000, 32, 544,
    };
    static const uint32_t default_acl[] = {
        0x00340002, 2,
        0x00140000, 0x1f01ff, 0x101, 0x05000000, 18,
        0x00180000, 0x1200a9, 0x201, 0x05000000, 32, 544,
    };
    uint32_t label[] = {
        0x001c0002, 1, 0x00140011, 1, 0x101, 0x10000000, 8192,
    };
    struct absolute_sd explicit = { .revision = 1 };
    uint64_t subject[4];
    NTSTATUS failure = 0;

    SeCaptureSubjectContext(subject);
    SeLockSubjectContext(subject);
    for (uint32_t index = 0; index < 7; ++index) {
        struct relative_sd *result = 0;
        const void *dacl = index == 1 ? default_acl : index == 2 ? 0 : public_acl;
        uint32_t dacl_size = index == 1 ? sizeof(default_acl) : index == 2 ? 0 : sizeof(public_acl);
        uint32_t sacl_size = index >= 3 && index <= 5 ? sizeof(label) : 0;
        uint32_t owner_offset = sizeof(*result) + sacl_size + dacl_size;
        uint16_t control = sacl_size ? 0x8814 : 0x8004;
        NTSTATUS status;

        explicit.control = index >= 3 ? 0x14 : 4;
        explicit.dacl = index == 2 ? 0 : SePublicDefaultDacl;
        explicit.sacl = sacl_size ? label : 0;
        label[3] = index == 4 ? 0 : 1;
        label[6] = index == 5 ? 0x5000 : 0x2000;
        status = SeAssignSecurity(0, index == 1 ? 0 : &explicit,
                                  (void **)&result, 0, subject, mapping, 1);
        if (status || !result ||
            !RtlValidRelativeSecurityDescriptor(result, owner_offset + sizeof(owner) + sizeof(group), 3) ||
            result->control != control || result->owner != owner_offset ||
            result->group != owner_offset + sizeof(owner) ||
            result->sacl != (sacl_size ? sizeof(*result) : 0) ||
            result->dacl != (dacl_size ? sizeof(*result) + sacl_size : 0) ||
            !bytes_equal(part(result, result->owner), owner, sizeof(owner)) ||
            !bytes_equal(part(result, result->group), group, sizeof(group)) ||
            (dacl_size && !bytes_equal(part(result, result->dacl), dacl, dacl_size)) ||
            (sacl_size && !bytes_equal(part(result, result->sacl), label, sacl_size)))
            failure = (NTSTATUS)(0xc0012170U + index);
        if (SeDeassignSecurity((void **)&result) || result)
            failure = (NTSTATUS)0xc0012177U;
        if (failure)
            break;
    }
    if (!failure) {
        void *unchanged = (void *)1;
        NTSTATUS status = SeAssignSecurity(&explicit, &explicit, &unchanged,
                                          0, subject, mapping, 1);

        if (status != (NTSTATUS)0xc00000bbU || unchanged != (void *)1)
            failure = (NTSTATUS)0xc0012178U;
        if (SeAssignSecurity(0, &explicit, (void **)1, 0, subject, mapping, 1) !=
            (NTSTATUS)0xc0000005U)
            failure = (NTSTATUS)0xc0012179U;
    }
    SeUnlockSubjectContext(subject);
    SeReleaseSubjectContext(subject);
    return failure;
}

NTSTATUS DriverEntry(struct driver_object *driver, void *registry)
{
    static const uint32_t expected[4] = {0x120089, 0x120116, 0x1200a0, 0x1f01ff};
    const uint32_t *mapping;
    const unsigned char *file_type;
    NTSTATUS status;

    (void)registry;
    if (image_anchor != (void *)&image_anchor) return (NTSTATUS)0xc00121ffU;
    mapping = IoGetFileObjectGenericMapping();
    file_type = IoFileObjectType;
    if (!mapping || !file_type || (const void *)mapping == file_type + 0x4c ||
        !bytes_equal(mapping, expected, sizeof(expected)) ||
        !bytes_equal(file_type + 0x4c, expected, sizeof(expected)))
        return (NTSTATUS)0xc0012140U;
    for (uint32_t index = 0; index < 4; ++index) {
        uint32_t access = (0x80000000U >> index) | 0x01000000U;

        RtlMapGenericMask(&access, mapping);
        if (access != (expected[index] | 0x01000000U))
            return (NTSTATUS)0xc0012141U;
    }
    status = test_device_security(driver);
    if (!status) status = test_snapshot();
    if (!status) status = test_deassign_security();
    if (!status) status = test_capture_security();
    if (!status) status = test_validate_relative_security();
    if (!status) status = test_validate_specialized_aces();
    if (!status) status = test_assign_security(mapping);
    if (!status && (IoGetFileObjectGenericMapping() != mapping ||
                    !bytes_equal(mapping, expected, sizeof(expected))))
        status = (NTSTATUS)0xc0012142U;
    if (!status)
        status = test_process_trust_ace();
    if (!status) driver->unload = unload;
    return status;
}
