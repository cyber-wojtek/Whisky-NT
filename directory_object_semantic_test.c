/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    USHORT *buffer;
};

struct object_attributes {
    ULONG length;
    ULONG padding;
    unsigned long long root_directory;
    unsigned long long object_name;
    ULONG attributes;
    ULONG padding2;
    unsigned long long security_descriptor;
    unsigned long long security_quality_of_service;
};

struct driver_object {
    USHORT type;
    USHORT size;
    void *device_object;
    ULONG flags;
    void *driver_start;
    ULONG driver_size;
    void *driver_section;
    void *driver_extension;
    struct unicode_string driver_name;
    struct unicode_string *hardware_database;
    void *fast_io_dispatch;
    void *driver_init;
    void *driver_start_io;
    void (*driver_unload)(struct driver_object *);
    void *major_function[28];
};

_Static_assert(__builtin_offsetof(struct driver_object, driver_unload) == 0x68,
               "DRIVER_OBJECT.DriverUnload offset");
_Static_assert(sizeof(struct driver_object) == 0x150,
               "DRIVER_OBJECT AMD64 size");

__declspec(dllimport) NTSTATUS ZwCreateDirectoryObject(
    unsigned long long *, ULONG, const struct object_attributes *);
__declspec(dllimport) NTSTATUS ZwClose(unsigned long long);

#define STATUS_SUCCESS 0x00000000L
#define STATUS_INVALID_PARAMETER 0xc000000dL
#define STATUS_OBJECT_NAME_EXISTS 0x40000000L
#define STATUS_OBJECT_NAME_COLLISION 0xc0000035L
#define OBJ_CASE_INSENSITIVE 0x40U
#define OBJ_OPENIF 0x80U
#define OBJ_KERNEL_HANDLE 0x200U
#define DIRECTORY_ACCESS 0x000f000fU

static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&force_base_relocation;

static const USHORT directory_name[] = {
    '\\', 'W', 'h', 'i', 's', 'k', 'y', 'Z', 'w', 'D', 'i', 'r', 'e', 'c', 't', 'o', 'r', 'y'
};

static NTSTATUS create_named(unsigned long long *handle, ULONG attributes)
{
    struct unicode_string name = {
        sizeof(directory_name), sizeof(directory_name), 0,
        (USHORT *)directory_name,
    };
    struct object_attributes object_attributes = {
        sizeof(object_attributes), 0, 0, (unsigned long long)(void *)&name,
        attributes, 0, 0, 0,
    };

    return ZwCreateDirectoryObject(handle, DIRECTORY_ACCESS,
                                   &object_attributes);
}

static void directory_object_unload(struct driver_object *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    unsigned long long parent_handle = 0;
    unsigned long long open_if_handle_a = 0;
    unsigned long long open_if_handle_b = 0;
    unsigned long long child_handle = 0;
    unsigned long long recreated_parent = 0;
    NTSTATUS result = STATUS_SUCCESS;
    ULONG ordinary_attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;

    (void)driver_object;
    (void)registry_path;
    if (!force_base_relocation)
        return (NTSTATUS)0xc0010200L;
    ((struct driver_object *)driver_object)->driver_unload =
        directory_object_unload;

    result = create_named(&parent_handle, ordinary_attributes);
    if (result != STATUS_SUCCESS || !parent_handle) {
        result = (NTSTATUS)0xc0010201L;
        goto cleanup;
    }

    {
        unsigned long long collision_handle = 0xfeedfacecafebeefULL;

        result = create_named(&collision_handle, ordinary_attributes);
        if (result != STATUS_OBJECT_NAME_COLLISION ||
            collision_handle != 0xfeedfacecafebeefULL) {
            result = (NTSTATUS)0xc0010202L;
            goto cleanup;
        }
    }

    result = create_named(&open_if_handle_a,
                          ordinary_attributes | OBJ_OPENIF);
    if (result != STATUS_OBJECT_NAME_EXISTS || !open_if_handle_a ||
        open_if_handle_a == parent_handle) {
        result = (NTSTATUS)0xc0010203L;
        goto cleanup;
    }
    result = create_named(&open_if_handle_b,
                          ordinary_attributes | OBJ_OPENIF);
    if (result != STATUS_OBJECT_NAME_EXISTS || !open_if_handle_b ||
        open_if_handle_b == open_if_handle_a ||
        open_if_handle_b == parent_handle) {
        result = (NTSTATUS)0xc0010204L;
        goto cleanup;
    }

    {
        static const USHORT child_name_buffer[] = {'C', 'h', 'i', 'l', 'd'};
        struct unicode_string child_name = {
            sizeof(child_name_buffer), sizeof(child_name_buffer), 0,
            (USHORT *)child_name_buffer,
        };
        struct object_attributes child_attributes = {
            sizeof(child_attributes), 0, parent_handle,
            (unsigned long long)(void *)&child_name,
            ordinary_attributes, 0, 0, 0,
        };

        result = ZwCreateDirectoryObject(&child_handle, DIRECTORY_ACCESS,
                                         &child_attributes);
        if (result != STATUS_SUCCESS || !child_handle) {
            result = (NTSTATUS)0xc0010205L;
            goto cleanup;
        }
    }

    if (ZwClose(open_if_handle_b) != STATUS_SUCCESS) {
        result = (NTSTATUS)0xc0010206L;
        goto cleanup;
    }
    open_if_handle_b = 0;
    if (ZwClose(open_if_handle_a) != STATUS_SUCCESS) {
        result = (NTSTATUS)0xc0010207L;
        goto cleanup;
    }
    open_if_handle_a = 0;
    if (ZwClose(parent_handle) != STATUS_SUCCESS) {
        result = (NTSTATUS)0xc0010208L;
        goto cleanup;
    }
    parent_handle = 0;

    {
        unsigned long long retained_collision_handle = 0xfeedfacecafebeefULL;

        result = create_named(&retained_collision_handle, ordinary_attributes);
        if (result != STATUS_OBJECT_NAME_COLLISION ||
            retained_collision_handle != 0xfeedfacecafebeefULL) {
            result = (NTSTATUS)0xc0010209L;
            goto cleanup;
        }
    }

    if (ZwClose(child_handle) != STATUS_SUCCESS) {
        result = (NTSTATUS)0xc001020aL;
        goto cleanup;
    }
    child_handle = 0;

    result = create_named(&recreated_parent, ordinary_attributes);
    if (result != STATUS_SUCCESS || !recreated_parent) {
        result = (NTSTATUS)0xc001020bL;
        goto cleanup;
    }
    if (ZwClose(recreated_parent) != STATUS_SUCCESS) {
        result = (NTSTATUS)0xc001020cL;
        goto cleanup;
    }
    recreated_parent = 0;

    {
        struct object_attributes invalid = { sizeof(invalid) - 4 };
        unsigned long long invalid_handle = 0xfeedfacecafebeefULL;

        result = ZwCreateDirectoryObject(&invalid_handle, DIRECTORY_ACCESS,
                                         &invalid);
        if (result != STATUS_INVALID_PARAMETER ||
            invalid_handle != 0xfeedfacecafebeefULL)
            result = (NTSTATUS)0xc001020dL;
        else
            result = STATUS_SUCCESS;
    }

cleanup:
    if (child_handle)
        ZwClose(child_handle);
    if (open_if_handle_b)
        ZwClose(open_if_handle_b);
    if (open_if_handle_a)
        ZwClose(open_if_handle_a);
    if (parent_handle)
        ZwClose(parent_handle);
    if (recreated_parent)
        ZwClose(recreated_parent);
    return result;
}
