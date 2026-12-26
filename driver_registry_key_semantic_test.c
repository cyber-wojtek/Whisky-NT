#include <stdint.h>

typedef int32_t NTSTATUS;

#define STATUS_INVALID_HANDLE ((NTSTATUS)0xc0000008)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xc0000022)
#define STATUS_OBJECT_NAME_INVALID ((NTSTATUS)0xc0000033)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034)
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xc0000024)
#define STATUS_REGISTRY_CORRUPT ((NTSTATUS)0xc000014c)

#define KEY_QUERY_VALUE 1
#define KEY_SET_VALUE 2
#define KEY_ALL_ACCESS 0xf003f
#define MAXIMUM_ALLOWED 0x02000000
#define OBJ_CASE_INSENSITIVE 0x40
#define OBJ_KERNEL_HANDLE 0x200
#define REG_SZ 1
#define REG_DWORD 4
#define DriverRegKeyParameters 0
#define DriverRegKeyPersistentState 1

struct unicode_string {
    uint16_t length;
    uint16_t maximum_length;
    const uint16_t *buffer;
};

struct object_attributes {
    uint32_t length;
    void *root_directory;
    const struct unicode_string *object_name;
    uint32_t attributes;
    void *security_descriptor;
    void *security_quality_of_service;
};

struct value_information {
    uint32_t title_index;
    uint32_t type;
    uint32_t data_length;
    uint32_t data;
};

struct handle_information {
    uint32_t attributes;
    uint32_t granted_access;
};

struct relative_security_descriptor {
    uint8_t revision;
    uint8_t reserved;
    uint16_t control;
    uint32_t owner;
    uint32_t group;
    uint32_t sacl;
    uint32_t dacl;
};

struct acl_header {
    uint8_t revision;
    uint8_t reserved;
    uint16_t length;
    uint16_t count;
    uint16_t padding;
};

struct access_ace {
    uint8_t type;
    uint8_t flags;
    uint16_t length;
    uint32_t mask;
    uint8_t sid_revision;
    uint8_t sid_count;
    uint8_t authority[6];
    uint32_t first_subauthority;
};

struct driver_object {
    uint8_t prefix[0x68];
    void (*unload)(struct driver_object *);
};

__declspec(dllimport) NTSTATUS IoOpenDriverRegistryKey(
    struct driver_object *driver, uint32_t type, uint32_t access,
    uint32_t flags, void **handle);
__declspec(dllimport) NTSTATUS ZwCreateKey(
    void **handle, uint32_t access, struct object_attributes *attributes,
    uint32_t title_index, struct unicode_string *class_name,
    uint32_t options, uint32_t *disposition);
__declspec(dllimport) NTSTATUS ZwDeleteKey(void *handle);
__declspec(dllimport) NTSTATUS ZwClose(void *handle);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(
    void *handle, const struct unicode_string *name, uint32_t info_class,
    void *buffer, uint32_t length, uint32_t *required);
__declspec(dllimport) NTSTATUS ZwSetValueKey(
    void *handle, const struct unicode_string *name, uint32_t title_index,
    uint32_t type, const void *data, uint32_t length);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(
    void *handle, uint32_t access, void *object_type, uint8_t mode,
    void **object, struct handle_information *information);
__declspec(dllimport) void ObfDereferenceObject(void *object);
__declspec(dllimport) NTSTATUS ObGetObjectSecurity(
    void *object, struct relative_security_descriptor **descriptor,
    uint8_t *allocated);
__declspec(dllimport) void ObReleaseObjectSecurity(
    struct relative_security_descriptor *descriptor, uint8_t allocated);

#define STRING(value) { sizeof(value) - sizeof(uint16_t), sizeof(value), value }

static const uint16_t type_text[] = u"Type";
static const uint16_t probe_text[] = u"TestValue";
static const uint16_t parameters_text[] = u"Parameters";
static const uint16_t separation_text[] =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\StateSeparation";
static const uint16_t redirection_text[] = u"RedirectionMap";
static const uint16_t keys_text[] = u"Keys";
static const uint16_t driver_state_text[] = u"DriverStatePath";
static const uint16_t target_path_text[] = u"TargetNtPath";
static const uint16_t alias_text[] = u"WhiskyDriverStateFixture";
static const uint16_t alias_path[] =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\WhiskyStandalone\\WhiskyDriverStateFixture";
static const uint16_t service_text[] = u"WhiskyStandalone";
static const struct unicode_string type_name = STRING(type_text);
static const struct unicode_string probe_name = STRING(probe_text);
static const struct unicode_string parameters_name = STRING(parameters_text);
static const struct unicode_string separation_name = STRING(separation_text);
static const struct unicode_string redirection_name = STRING(redirection_text);
static const struct unicode_string keys_name = STRING(keys_text);
static const struct unicode_string driver_state_name = STRING(driver_state_text);
static const struct unicode_string target_path_name = STRING(target_path_text);
static const struct unicode_string alias_name = STRING(alias_text);
static const struct unicode_string service_name = STRING(service_text);

static NTSTATUS create_key(void **handle, void *root,
                           const struct unicode_string *name,
                           uint32_t *created)
{
    struct object_attributes attributes;
    uint32_t disposition;
    NTSTATUS status;

    attributes.length = sizeof(attributes);
    attributes.root_directory = root;
    attributes.object_name = name;
    attributes.attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.security_descriptor = 0;
    attributes.security_quality_of_service = 0;
    status = ZwCreateKey(handle, KEY_ALL_ACCESS, &attributes, 0, 0, 0,
                         &disposition);
    if (status < 0)
        return status;
    if (created) {
        *created = disposition == 1;
        return 0;
    }
    if (disposition == 1)
        return 0;
    ZwClose(*handle);
    *handle = 0;
    return (NTSTATUS)0xc0017100;
}

static void close_key(void *handle, uint32_t created)
{
    if (!handle)
        return;
    if (created)
        ZwDeleteKey(handle);
    ZwClose(handle);
}

static int expect_open_failure(struct driver_object *driver, uint32_t type,
                               uint32_t access, uint32_t flags,
                               NTSTATUS expected)
{
    void *const untouched = (void *)(uintptr_t)1;
    void *handle = untouched;
    NTSTATUS status = IoOpenDriverRegistryKey(driver, type, access, flags,
                                             &handle);

    if (handle && handle != untouched)
        ZwClose(handle);
    return status == expected && handle == untouched;
}

static int expect_query(void *handle, const struct unicode_string *name,
                        uint32_t expected)
{
    struct value_information value;
    uint32_t required;

    return !ZwQueryValueKey(handle, name, 2, &value, sizeof(value), &required) &&
           required == sizeof(value) && value.type == REG_DWORD &&
           value.data_length == sizeof(expected) && value.data == expected;
}

static int expect_granted_access(void *handle, uint32_t expected)
{
    struct handle_information information;
    void *object;

    if (ObReferenceObjectByHandle(handle, 0, 0, 0, &object, &information))
        return 0;
    ObfDereferenceObject(object);
    return information.granted_access == expected;
}

static int expect_state_security(void *handle)
{
    static const uint32_t masks[] = {
        0x10000000, 0x80030006, 0x80000000, 0x80000000,
    };
    static const uint32_t subauthorities[] = { 80, 18, 32, 84 };
    struct relative_security_descriptor *descriptor = 0;
    const struct acl_header *acl;
    const uint8_t *bytes;
    void *object;
    uint8_t allocated;
    uint32_t offset;
    int valid = 0;

    if (ObReferenceObjectByHandle(handle, 0, 0, 0, &object, 0))
        return 0;
    if (ObGetObjectSecurity(object, &descriptor, &allocated) || !descriptor)
        goto out;
    if (descriptor->revision != 1 || (descriptor->control & 0x8004) != 0x8004 ||
        !descriptor->owner || !descriptor->group || !descriptor->dacl)
        goto release;
    bytes = (const uint8_t *)descriptor;
    if (*(const uint32_t *)(bytes + descriptor->owner + 8) != 80 ||
        *(const uint32_t *)(bytes + descriptor->group + 8) != 80)
        goto release;
    acl = (const void *)(bytes + descriptor->dacl);
    if (acl->revision != 2 || acl->count != sizeof(masks) / sizeof(masks[0]))
        goto release;
    offset = sizeof(*acl);
    for (unsigned int index = 0; index < acl->count; ++index) {
        const struct access_ace *ace;

        if (offset + sizeof(*ace) > acl->length)
            goto release;
        ace = (const void *)((const uint8_t *)acl + offset);
        if (ace->type || ace->flags != 2 || ace->mask != masks[index] ||
            ace->sid_revision != 1 || ace->authority[5] != 5 ||
            ace->first_subauthority != subauthorities[index] ||
            ace->length != 16 + 4 * ace->sid_count)
            goto release;
        offset += ace->length;
    }
    valid = offset == acl->length;
release:
    ObReleaseObjectSecurity(descriptor, allocated);
out:
    ObfDereferenceObject(object);
    return valid;
}

static NTSTATUS check_persistent_state(struct driver_object *driver,
                                       void *service)
{
    static const struct unicode_string *const names[] = {
        &separation_name, &redirection_name, &keys_name,
    };
    struct {
        void *handle;
        uint32_t created;
    } keys[sizeof(names) / sizeof(names[0])];
    unsigned int opened = 0;
    void *local_state = 0, *mapping = 0, *alias = 0;
    void *redirected_service = 0, *redirected_state = 0, *handle = 0;
    void *parent = 0;
    uint32_t local_marker = 0x23456789;
    uint32_t redirected_marker = 0x3456789a;
    NTSTATUS status = (NTSTATUS)0xc0017111;

    for (; opened < sizeof(keys) / sizeof(keys[0]); ++opened) {
        if (create_key(&keys[opened].handle, parent, names[opened],
                       &keys[opened].created))
            goto out;
        parent = keys[opened].handle;
    }

    status = (NTSTATUS)0xc0017112;
    if (IoOpenDriverRegistryKey(driver, DriverRegKeyPersistentState,
                                KEY_ALL_ACCESS, 0, &local_state) ||
        !expect_state_security(local_state) ||
        ZwSetValueKey(local_state, &probe_name, 0, REG_DWORD, &local_marker,
                      sizeof(local_marker)) ||
        IoOpenDriverRegistryKey(driver, DriverRegKeyPersistentState,
                                KEY_QUERY_VALUE, 0, &handle) ||
        !expect_query(handle, &probe_name, local_marker) || ZwClose(handle))
        goto out;
    handle = 0;

    status = (NTSTATUS)0xc0017113;
    if (create_key(&mapping, parent, &driver_state_name, 0) ||
        ZwSetValueKey(mapping, &target_path_name, 0, REG_DWORD, &local_marker,
                      sizeof(local_marker)) ||
        !expect_open_failure(driver, DriverRegKeyPersistentState,
                             KEY_QUERY_VALUE, 0, STATUS_OBJECT_TYPE_MISMATCH) ||
        ZwSetValueKey(mapping, &target_path_name, 0, REG_SZ, 0, 0) ||
        !expect_open_failure(driver, DriverRegKeyPersistentState,
                             KEY_QUERY_VALUE, 0, STATUS_OBJECT_NAME_INVALID))
        goto out;

    status = (NTSTATUS)0xc0017114;
    if (create_key(&alias, service, &alias_name, 0) ||
        ZwSetValueKey(mapping, &target_path_name, 0, REG_SZ, alias_path,
                      sizeof(alias_path)))
        goto out;
    if (IoOpenDriverRegistryKey(driver, DriverRegKeyPersistentState,
                                KEY_ALL_ACCESS, 0, &redirected_state))
        goto out;
    {
        uint32_t created;

        if (create_key(&redirected_service, alias, &service_name, &created) ||
            created || !expect_state_security(redirected_service))
            goto out;
    }
    if (!expect_state_security(redirected_state) ||
        ZwSetValueKey(redirected_state, &probe_name, 0, REG_DWORD,
                      &redirected_marker, sizeof(redirected_marker)) ||
        IoOpenDriverRegistryKey(driver, DriverRegKeyPersistentState,
                                KEY_QUERY_VALUE, 0, &handle) ||
        !expect_query(handle, &probe_name, redirected_marker))
        goto out;
    status = 0;

out:
    close_key(handle, 0);
    close_key(redirected_state, 1);
    close_key(redirected_service, 1);
    close_key(alias, 1);
    close_key(mapping, 1);
    close_key(local_state, 1);
    while (opened) {
        --opened;
        close_key(keys[opened].handle, keys[opened].created);
    }
    return status;
}

static void unload(struct driver_object *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(struct driver_object *driver,
                     const struct unicode_string *service_path)
{
    void *service = 0, *parameters = 0, *handle = 0, *closed;
    uint32_t service_type = 1;
    uint32_t marker = 0x13579bdf;
    uint32_t required;
    struct value_information value;
    NTSTATUS status = (NTSTATUS)0xc0017101;

    driver->unload = unload;
    if (!service_path || !service_path->length ||
        create_key(&service, 0, service_path, 0))
        goto out;

    status = (NTSTATUS)0xc0017102;
    if (!expect_open_failure(driver, DriverRegKeyParameters, KEY_QUERY_VALUE,
                             0, STATUS_INVALID_PARAMETER) ||
        ZwSetValueKey(service, &type_name, 0, REG_SZ, &service_type,
                      sizeof(service_type)) ||
        !expect_open_failure(driver, DriverRegKeyParameters, KEY_QUERY_VALUE,
                             0, STATUS_REGISTRY_CORRUPT) ||
        ZwSetValueKey(service, &type_name, 0, REG_DWORD, &service_type, 2) ||
        !expect_open_failure(driver, DriverRegKeyParameters, KEY_QUERY_VALUE,
                             0, STATUS_REGISTRY_CORRUPT) ||
        ZwSetValueKey(service, &type_name, 0, REG_DWORD, &service_type,
                      sizeof(service_type)))
        goto out;

    status = (NTSTATUS)0xc0017103;
    if (!expect_open_failure(driver, DriverRegKeyParameters, KEY_QUERY_VALUE,
                             0, STATUS_OBJECT_NAME_NOT_FOUND) ||
        !expect_open_failure(driver, DriverRegKeyParameters, KEY_QUERY_VALUE,
                             1, STATUS_INVALID_PARAMETER) ||
        !expect_open_failure(driver, 2, KEY_QUERY_VALUE, 0,
                             STATUS_INVALID_PARAMETER) ||
        create_key(&parameters, service, &parameters_name, 0) ||
        ZwSetValueKey(parameters, &probe_name, 0, REG_DWORD, &marker,
                      sizeof(marker)))
        goto out;

    status = (NTSTATUS)0xc0017104;
    if (!expect_open_failure(driver, DriverRegKeyParameters, KEY_SET_VALUE,
                             0, STATUS_ACCESS_DENIED) ||
        IoOpenDriverRegistryKey(driver, DriverRegKeyParameters,
                                MAXIMUM_ALLOWED, 0, &handle) ||
        (int64_t)(uintptr_t)handle >= 0 ||
        !expect_query(handle, &probe_name, marker) ||
        !expect_granted_access(handle, 0x20019))
        goto out;
    closed = handle;
    status = (NTSTATUS)0xc0017105;
    if (ZwClose(handle))
        goto out;
    handle = 0;
    if (ZwQueryValueKey(closed, &probe_name, 2, &value, sizeof(value),
                        &required) != STATUS_INVALID_HANDLE ||
        ZwClose(closed) != STATUS_INVALID_HANDLE)
        goto out;

    status = check_persistent_state(driver, service);

out:
    close_key(handle, 0);
    close_key(parameters, 1);
    close_key(service, 1);
    return status;
}
