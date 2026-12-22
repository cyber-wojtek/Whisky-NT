/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;

#define NULL ((void *)0)

void *memset(void *destination, int value, unsigned long long length)
{
    UCHAR *bytes = destination;

    for (unsigned long long index = 0; index < length; ++index)
        bytes[index] = (UCHAR)value;
    return destination;
}

void *memcpy(void *destination, const void *source,
             unsigned long long length)
{
    UCHAR *to = destination;
    const UCHAR *from = source;

    for (unsigned long long index = 0; index < length; ++index)
        to[index] = from[index];
    return destination;
}

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    unsigned short *buffer;
};

struct query_table {
    void *query_routine;
    ULONG flags;
    ULONG padding0;
    unsigned short *name;
    void *entry_context;
    ULONG default_type;
    ULONG padding1;
    void *default_data;
    ULONG default_length;
    ULONG padding2;
};

struct object_attributes {
    ULONG length;
    void *root_directory;
    struct unicode_string *object_name;
    ULONG attributes;
    void *security_descriptor;
    void *security_quality_of_service;
};

__declspec(dllimport) NTSTATUS RtlQueryRegistryValuesEx(
    ULONG relative_to, unsigned short *path, struct query_table *table,
    void *context);
__declspec(dllimport) NTSTATUS RtlCheckRegistryKey(ULONG relative_to,
                                                   unsigned short *path);
__declspec(dllimport) void RtlFreeUnicodeString(struct unicode_string *string);
__declspec(dllimport) NTSTATUS ZwOpenKey(void **handle, ULONG access,
                                       struct object_attributes *attributes);
__declspec(dllimport) NTSTATUS ZwClose(void *handle);
__declspec(dllimport) NTSTATUS ZwCreateKey(
    void **handle, ULONG access, struct object_attributes *attributes,
    ULONG title_index, struct unicode_string *class_name,
    ULONG create_options, ULONG *disposition);
__declspec(dllimport) NTSTATUS ZwDeleteKey(void *handle);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(
    void *handle, struct unicode_string *name, ULONG information_class,
    void *buffer, ULONG length, ULONG *required);
__declspec(dllimport) NTSTATUS ZwSetValueKey(
    void *handle, struct unicode_string *name, ULONG title_index, ULONG type,
    const void *data, ULONG data_length);
__declspec(dllimport) NTSTATUS ZwDeleteValueKey(
    void *handle, struct unicode_string *name);
__declspec(dllimport) NTSTATUS CmRegisterCallbackEx(
    void *callback, struct unicode_string *altitude, void *driver_object,
    void *context, unsigned long long *cookie, void *reserved);
__declspec(dllimport) NTSTATUS CmUnRegisterCallback(unsigned long long cookie);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(
    void *handle, ULONG access, void *object_type, UCHAR mode,
    void **object, void *handle_information);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandleWithTag(
    void *handle, ULONG access, void *object_type, UCHAR mode, ULONG tag,
    void **object, void *handle_information);
__declspec(dllimport) long ObfDereferenceObjectWithTag(void *object, ULONG tag);
__declspec(dllimport) void *ObGetObjectType(void *object);
__declspec(dllimport) NTSTATUS ObReferenceObjectByPointer(
    void *object, ULONG access, void *object_type, UCHAR mode);
__declspec(dllimport) UCHAR ObReferenceObjectSafe(void *object);
__declspec(dllimport) void *IoFileObjectType;

#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034L)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xc0000008L)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000dL)
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xc0000022L)
#define STATUS_OBJECT_TYPE_MISMATCH ((NTSTATUS)0xc0000024L)
#define STATUS_SUCCESS ((NTSTATUS)0)
#define OBJ_CASE_INSENSITIVE 0x00000040UL
#define OBJ_INHERIT 0x00000002UL
#define OBJ_KERNEL_HANDLE 0x00000200UL
#define OBJ_OPENIF 0x00000080UL
#define KEY_QUERY_VALUE 1UL
#define KEY_SET_VALUE 2UL
#define KEY_CREATE_SUB_KEY 4UL
#define DELETE_ACCESS 0x00010000UL
#define REG_OPTION_VOLATILE 1UL
#define RTL_REGISTRY_HANDLE 0x40000000UL
#define KERNEL_HANDLE_MASK 0xffffffff80000000ULL
#define RTL_QUERY_REGISTRY_SUBKEY 0x00000001UL
#define RTL_QUERY_REGISTRY_TOPKEY 0x00000002UL
#define RTL_QUERY_REGISTRY_REQUIRED 0x00000004UL
#define RTL_QUERY_REGISTRY_NOVALUE 0x00000008UL
#define RTL_QUERY_REGISTRY_NOEXPAND 0x00000010UL
#define RTL_QUERY_REGISTRY_DIRECT 0x00000020UL
#define RTL_QUERY_REGISTRY_DELETE 0x00000040UL
#define RTL_QUERY_REGISTRY_TYPECHECK 0x00000100UL
#define REG_DWORD_BIG_ENDIAN 5UL
#define REG_LINK 6UL
#define REG_FULL_RESOURCE_DESCRIPTOR 9UL

static unsigned short key_path[] = {
    '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
    '\\','S','y','s','t','e','m','\\','C','o','n','t','r','o','l','S','e','t','0','0','1',
    '\\','S','e','r','v','i','c','e','s','\\','R','e','g','i','s','t','r','y','S','e','m','a','n','t','i','c',0
};
static unsigned short user_relative_path[] = {
    'R','e','g','i','s','t','r','y','S','e','m','a','n','t','i','c',0
};
static unsigned short child_path[] = {
    '\\','R','e','g','i','s','t','r','y','\\','M','a','c','h','i','n','e',
    '\\','S','y','s','t','e','m','\\','C','o','n','t','r','o','l','S','e','t','0','0','1',
    '\\','S','e','r','v','i','c','e','s','\\','R','e','g','i','s','t','r','y','S','e','m','a','n','t','i','c','\\','C','h','i','l','d',0
};
static unsigned short dword_name[] = {'D','w','o','r','d',0};
static unsigned short string_name[] = {'S','t','r','i','n','g',0};
static unsigned short binary_name[] = {'B','i','n','a','r','y',0};
static unsigned short expand_name[] = {'E','x','p','a','n','d',0};
static unsigned short multi_name[] = {'M','u','l','t','i',0};
static unsigned short big_endian_name[] = {'B','i','g','E','n','d','i','a','n',0};
static unsigned short link_name[] = {'L','i','n','k',0};
static unsigned short full_resource_name[] = {
    'F','u','l','l','R','e','s','o','u','r','c','e',0
};
static unsigned short empty_name[] = {'E','m','p','t','y',0};
static unsigned short child_value_name[] = {'V','a','l','u','e',0};
static unsigned short user_value_name[] = {'U','s','e','r','V','a','l','u','e',0};
static unsigned short missing_name[] = {'M','i','s','s','i','n','g',0};
static unsigned short child_missing_name[] = {'C','h','i','l','d','M','i','s','s','i','n','g',0};

static unsigned long callback_count;
static unsigned long novalue_count;
static unsigned long multi_count;
static unsigned long registry_callback_calls;
static unsigned long registry_key_delete_pre_calls;
static unsigned long registry_key_delete_post_calls;
static unsigned long long registry_callback_cookies[3];
static unsigned short registry_callback_altitude_a[] = {'1', 0};
static unsigned short registry_callback_altitude_b[] = {'2', 0};
static unsigned short registry_callback_altitude_c[] = {'1','0',0};
static unsigned long long registry_callback_order;
static unsigned short callback_probe_name[] = {
    'C','a','l','l','b','a','c','k','P','r','o','b','e',0
};
static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&callback_count;

static NTSTATUS callback(unsigned short *name, ULONG type, void *data,
                         ULONG length, void *context, void *entry_context)
{
    unsigned long *count = entry_context;

    (void)context;
    if (!name && type == 0 && !data && length == 0) {
        ++novalue_count;
        return STATUS_SUCCESS;
    }
    if (type == 7) {
        return STATUS_INVALID_PARAMETER;
    }
    if (type == 1 && data && length >= 2 &&
        ((unsigned short *)data)[length / 2 - 1] == 0)
        ++multi_count;
    if (count)
        ++*count;
    ++callback_count;
    return STATUS_SUCCESS;
}

static NTSTATUS count_child_values(unsigned short *name, ULONG type, void *data,
                                   ULONG length, void *context,
                                   void *entry_context)
{
    ULONG *count = entry_context;

    (void)context;
    if (!name || (name[0] != 'D' && name[0] != 'V') || name[5] ||
        type != 4 || length != sizeof(ULONG) || !data ||
        *(ULONG *)data != 0x11223344UL)
        return STATUS_INVALID_PARAMETER;
    ++*count;
    return STATUS_SUCCESS;
}

static NTSTATUS reject_enumerated_value(unsigned short *name, ULONG type,
                                       void *data, ULONG length, void *context,
                                       void *entry_context)
{
    (void)name;
    (void)type;
    (void)data;
    (void)length;
    (void)context;
    (void)entry_context;
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS registry_key_delete_notification(ULONG notify_class,
                                                 void *argument)
{
    struct delete_key_information {
        void *object;
        void *call_context;
        void *object_context;
        void *reserved;
    };
    struct post_operation_information {
        void *object;
        NTSTATUS status;
        void *pre_information;
        NTSTATUS return_status;
        void *call_context;
        void *object_context;
        void *reserved;
    };

    if (notify_class == 0) {
        struct delete_key_information *information = argument;

        if (!information || !information->object)
            return STATUS_INVALID_PARAMETER;
        ++registry_key_delete_pre_calls;
        return STATUS_SUCCESS;
    }
    if (notify_class == 15) {
        struct post_operation_information *information = argument;

        if (!information || !information->object ||
            !information->pre_information || information->status ||
            information->return_status)
            return STATUS_INVALID_PARAMETER;
        ++registry_key_delete_post_calls;
        return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS registry_observe_callback(void *context, ULONG notify_class,
                                          void *argument)
{
    if (notify_class == 0 || notify_class == 15)
        return registry_key_delete_notification(notify_class, argument);
    if (((unsigned long long)context != 1 &&
         (unsigned long long)context != 3) ||
        (notify_class != 1 && notify_class != 2 &&
         notify_class != 16 && notify_class != 17))
        return STATUS_INVALID_PARAMETER;
    ++registry_callback_calls;
    registry_callback_order = registry_callback_order * 10 +
                              (unsigned long long)context;
    return STATUS_SUCCESS;
}

static NTSTATUS registry_veto_callback(void *context, ULONG notify_class,
                                       void *argument)
{
    struct set_value_information {
        void *object;
        struct unicode_string *name;
        ULONG title_index;
        ULONG type;
        ULONG data_size;
        void *data;
    } *set_information = argument;
    struct delete_value_information {
        void *object;
        struct unicode_string *name;
    } *delete_information = argument;
    int veto = 0;

    if (notify_class == 0 || notify_class == 15) {
        if ((unsigned long long)context != 2)
            return STATUS_INVALID_PARAMETER;
        return registry_key_delete_notification(notify_class, argument);
    }
    if ((unsigned long long)context != 2 ||
        (notify_class != 1 && notify_class != 2 &&
         notify_class != 16 && notify_class != 17))
        return STATUS_INVALID_PARAMETER;
    ++registry_callback_calls;
    registry_callback_order = registry_callback_order * 10 + 2;
    if (notify_class == 1)
        veto = set_information->type == 4;
    else if (notify_class == 2)
        veto = delete_information->name->length !=
                   sizeof(callback_probe_name) - sizeof(USHORT) ||
               delete_information->name->buffer[0] != 'C';
    return veto ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

void DriverUnload(void *driver_object)
{
    (void)driver_object;
    if (registry_callback_cookies[1])
        CmUnRegisterCallback(registry_callback_cookies[1]);
    if (registry_callback_cookies[0])
        CmUnRegisterCallback(registry_callback_cookies[0]);
    if (registry_callback_cookies[2])
        CmUnRegisterCallback(registry_callback_cookies[2]);
    registry_callback_cookies[0] = 0;
    registry_callback_cookies[1] = 0;
}

struct close_query_context {
    void *handle;
    ULONG calls;
};

static NTSTATUS close_query_key(unsigned short *name, ULONG type, void *data,
                               ULONG length, void *context,
                               void *entry_context)
{
    struct close_query_context *close = entry_context;
    NTSTATUS status;

    (void)context;
    if (!name || type != 4 || !data || length != sizeof(ULONG) || close->calls)
        return STATUS_INVALID_PARAMETER;
    ++close->calls;
    status = ZwClose(close->handle);
    if (!status)
        close->handle = NULL;
    return status;
}

static NTSTATUS check_query_handle_lifetime(void)
{
    struct unicode_string name = {
        sizeof(child_path) - sizeof(USHORT), sizeof(child_path), 0, child_path
    };
    struct object_attributes attributes = {
        sizeof(attributes), NULL, &name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL
    };
    struct query_table table[3] = {};
    struct close_query_context close = {};
    NTSTATUS status;
    ULONG result = 0;

    if (RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, (void *)0xdead,
                                 table, NULL))
        return (NTSTATUS)0xc0010037L;
    table[0].query_routine = callback;
    table[0].flags = RTL_QUERY_REGISTRY_NOVALUE;
    if (RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, (void *)0xdead,
                                 table, NULL))
        return (NTSTATUS)0xc0010038L;
    --novalue_count;

    table[0].query_routine = close_query_key;
    table[0].flags = RTL_QUERY_REGISTRY_DELETE;
    table[0].entry_context = &close;
    table[0].name = child_value_name;
    table[1].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[1].name = child_value_name;
    table[1].entry_context = &result;
    if (ZwOpenKey(&close.handle, KEY_QUERY_VALUE, &attributes))
        return (NTSTATUS)0xc0010039L;
    status = RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, close.handle,
                                      table, NULL);
    if (close.handle)
        ZwClose(close.handle);
    if (status != STATUS_INVALID_HANDLE || close.calls != 1 || result)
        return (NTSTATUS)0xc001003aL;

    close = (struct close_query_context){};
    if (ZwOpenKey(&close.handle, KEY_QUERY_VALUE, &attributes))
        return (NTSTATUS)0xc001003bL;
    table[0].flags = 0;
    table[0].name = NULL;
    table[1] = (struct query_table){};
    status = RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, close.handle,
                                      table, NULL);
    if (close.handle)
        ZwClose(close.handle);
    if (status != STATUS_INVALID_HANDLE || close.calls != 1)
        return (NTSTATUS)0xc001003cL;

    table[0] = (struct query_table){};
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_REQUIRED;
    table[0].name = child_value_name;
    table[0].entry_context = &result;
    if (RtlQueryRegistryValuesEx(0, child_path, table, NULL) ||
        result != 0x11223344UL)
        return (NTSTATUS)0xc001003dL;
    return STATUS_SUCCESS;
}

static NTSTATUS verify_mutated_registry_types(void)
{
    static unsigned short big_name[] = {'B','i','g','E','n','d','i','a','n',0};
    static unsigned short link_value_name[] = {'L','i','n','k',0};
    static unsigned short resource_name[] = {
        'F','u','l','l','R','e','s','o','u','r','c','e',0
    };
    ULONG big_endian = 0;
    struct { ULONG length; ULONG type; UCHAR data[16]; } typed = {
        sizeof(typed), 0, { 0 }
    };
    struct query_table table[2] = { 0 };
    NTSTATUS status;

    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = big_name;
    table[0].entry_context = &big_endian;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || big_endian != 0xefbeaddeUL)
        return (NTSTATUS)0xc0010040L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = link_value_name;
    table[0].entry_context = &typed;
    typed.length = sizeof(typed);
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || typed.length != 6 || typed.type != REG_LINK ||
        typed.data[0] != 'z' || typed.data[2] != 'w' || typed.data[4] != 0)
        return (NTSTATUS)0xc0010041L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = resource_name;
    table[0].entry_context = &typed;
    typed.length = sizeof(typed);
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || typed.length != 8 ||
        typed.type != REG_FULL_RESOURCE_DESCRIPTOR ||
        typed.data[0] != 0x08 || typed.data[7] != 0x01)
        return (NTSTATUS)0xc0010042L;
    return STATUS_SUCCESS;
}

static NTSTATUS check_key_handles(void)
{
    static unsigned short relative_child[] = L"cHiLd";
    static unsigned short absent[] = L"MissingChild";
    static unsigned short volatile_child[] = L"VolatileCreateOption";
    struct unicode_string absolute_name = {
        sizeof(key_path) - sizeof(USHORT), sizeof(key_path), 0, key_path
    };
    struct unicode_string child_name = {
        sizeof(relative_child) - sizeof(USHORT), sizeof(relative_child), 0,
        relative_child
    };
    struct unicode_string volatile_name = {
        sizeof(volatile_child) - sizeof(USHORT), sizeof(volatile_child), 0,
        volatile_child
    };
    struct object_attributes attributes = {
        sizeof(attributes), NULL, &absolute_name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL
    };
    void *kernel_handle = NULL;
    void *process_handle = NULL;
    void *tagged_child = NULL;
    void *child_handle = NULL;
    void *unused_handle = NULL;
    void *existing_key_handle = NULL;
    void *create_parent_handle = NULL;
    void *volatile_key_handle = NULL;
    struct object_attributes volatile_attributes = {
        sizeof(volatile_attributes), NULL, &volatile_name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL
    };
    struct query_table table[2] = {};
    struct unicode_string value_name = {
        sizeof(dword_name) - sizeof(USHORT), sizeof(dword_name), 0, dword_name
    };
    ULONG value_information[4] = {};
    UCHAR full_value_information[40] = {};
    ULONG required = 0;
    ULONG disposition = 0;
    ULONG result = 0;
    NTSTATUS delete_status;
    unsigned long long handle_info[1] = {};
    void *referenced = NULL;
    void *key_type = NULL;
    NTSTATUS status = (NTSTATUS)0xc0010030L;

    if (ZwOpenKey(&kernel_handle, KEY_SET_VALUE, &attributes) ||
        ((unsigned long long)kernel_handle & KERNEL_HANDLE_MASK) !=
            KERNEL_HANDLE_MASK)
        goto done;
    status = (NTSTATUS)0xc0010043L;
    if (ZwCreateKey(&existing_key_handle, KEY_QUERY_VALUE, &attributes, 0,
                    NULL, 0, &disposition) != (NTSTATUS)0x40000000L ||
        !existing_key_handle || disposition != 2)
        goto done;
    if (ZwClose(existing_key_handle))
        goto done;
    existing_key_handle = NULL;
    status = (NTSTATUS)0xc0010044L;
    if (ZwCreateKey(&existing_key_handle, KEY_QUERY_VALUE, &attributes, 0,
                    NULL, 0, NULL) != (NTSTATUS)0x40000000L ||
        !existing_key_handle)
        goto done;
    if (ZwClose(existing_key_handle))
        goto done;
    existing_key_handle = NULL;
    status = (NTSTATUS)0xc0010045L;
    if (ZwOpenKey(&create_parent_handle, KEY_CREATE_SUB_KEY, &attributes))
        goto done;
    volatile_attributes.root_directory = create_parent_handle;

    /* A prior invocation may have left this fixture-owned volatile key in
     * the live hive. Retire that exact child before checking first-create
     * disposition, then verify deletion and recreation below. */
    if (ZwCreateKey(&volatile_key_handle,
                    KEY_QUERY_VALUE | DELETE_ACCESS,
                    &volatile_attributes, 0, NULL, REG_OPTION_VOLATILE,
                    &disposition) < 0 || !volatile_key_handle)
        goto done;
    delete_status = ZwDeleteKey(volatile_key_handle);
    if (delete_status) {
        status = (NTSTATUS)(0xc0020000UL |
                            ((ULONG)delete_status & 0x0000ffffUL));
        goto done;
    }
    if (ZwClose(volatile_key_handle))
        goto done;
    volatile_key_handle = NULL;

    disposition = 0;
    if (ZwCreateKey(&volatile_key_handle,
                    KEY_QUERY_VALUE | DELETE_ACCESS,
                    &volatile_attributes, 0, NULL, REG_OPTION_VOLATILE,
                    &disposition) || !volatile_key_handle || disposition != 1)
        goto done;
    disposition = 0;
    if (ZwCreateKey(&existing_key_handle, KEY_QUERY_VALUE,
                    &volatile_attributes, 0, NULL, 0, &disposition) !=
            (NTSTATUS)0x40000000L ||
        !existing_key_handle || disposition != 2)
        goto done;
    if (ZwClose(existing_key_handle))
        goto done;
    existing_key_handle = NULL;
    if (ZwCreateKey(&volatile_key_handle, KEY_QUERY_VALUE,
                    &volatile_attributes, 0, NULL, 0x80, NULL) !=
        STATUS_INVALID_PARAMETER)
        goto done;
    delete_status = ZwDeleteKey(volatile_key_handle);
    if (delete_status) {
        status = (NTSTATUS)(0xc0020000UL |
                            ((ULONG)delete_status & 0x0000ffffUL));
        goto done;
    }
    if (ZwClose(volatile_key_handle))
        goto done;
    volatile_key_handle = NULL;
    if (ZwCreateKey(&volatile_key_handle,
                    KEY_QUERY_VALUE | DELETE_ACCESS,
                    &volatile_attributes, 0, NULL, REG_OPTION_VOLATILE,
                    &disposition) || !volatile_key_handle || disposition != 1)
        goto done;
    delete_status = ZwDeleteKey(volatile_key_handle);
    if (delete_status) {
        status = (NTSTATUS)(0xc0020000UL |
                            ((ULONG)delete_status & 0x0000ffffUL));
        goto done;
    }
    if (ZwClose(volatile_key_handle))
        goto done;
    volatile_key_handle = NULL;
    if (registry_key_delete_pre_calls != 9 ||
        registry_key_delete_post_calls != 9)
        goto done;
    if (ZwClose(create_parent_handle))
        goto done;
    create_parent_handle = NULL;
    attributes.attributes |= OBJ_OPENIF;
    disposition = 0;
    if (ZwCreateKey(&existing_key_handle, KEY_QUERY_VALUE, &attributes, 0,
                    NULL, 0, &disposition) != (NTSTATUS)0x40000000L ||
        !existing_key_handle || disposition != 2)
        goto done;
    if (ZwClose(existing_key_handle))
        goto done;
    existing_key_handle = NULL;
    attributes.attributes &= ~OBJ_OPENIF;
    attributes.attributes = OBJ_CASE_INSENSITIVE | OBJ_INHERIT;
    status = (NTSTATUS)0xc0010031L;
    if (ZwOpenKey(&process_handle, KEY_QUERY_VALUE, &attributes) ||
        !process_handle || (unsigned long long)process_handle > 0x7ffffffc)
        goto done;
    status = (NTSTATUS)0xc0010039L;
    if (ObReferenceObjectByHandle(process_handle, KEY_QUERY_VALUE, 0, 1,
                                  &referenced, handle_info) ||
        (handle_info[0] & 0xffffffffULL) != OBJ_INHERIT ||
        !referenced || !((handle_info[0] >> 32) & KEY_QUERY_VALUE)) {
        goto done;
    }
    key_type = ObGetObjectType(referenced);
    if (!key_type ||
        ObReferenceObjectByPointer(referenced, 0, key_type, 1) ||
        !ObReferenceObjectSafe(referenced)) {
        goto done;
    }
    ObfDereferenceObjectWithTag(referenced, 0x7465534b);
    ObfDereferenceObjectWithTag(referenced, 0x7465534b);
    if (ObReferenceObjectByPointer(referenced, 0, NULL, 1) !=
        STATUS_OBJECT_TYPE_MISMATCH)
        goto done;
    referenced = NULL;
    if (ObReferenceObjectByHandle(process_handle, 0, IoFileObjectType, 1,
                                  &referenced, NULL) !=
        STATUS_OBJECT_TYPE_MISMATCH)
        goto done;
    if (referenced)
        ObfDereferenceObjectWithTag(referenced, 0x7465534b);
    referenced = NULL;
    if (ObReferenceObjectByHandleWithTag(process_handle, KEY_SET_VALUE, 0, 1,
                                         0x7465534b, &referenced, NULL) !=
            STATUS_ACCESS_DENIED)
        goto done;
    attributes.object_name = &child_name;
    attributes.root_directory =
        (void *)((unsigned long long)kernel_handle | 3);
    attributes.attributes |= OBJ_KERNEL_HANDLE;
    status = (NTSTATUS)0xc0010032L;
    if (ZwOpenKey(&child_handle, KEY_QUERY_VALUE, &attributes) || !child_handle)
        goto done;
    tagged_child = (void *)((unsigned long long)child_handle | 1);

    table[0].flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_REQUIRED;
    table[0].name = child_value_name;
    table[0].entry_context = &result;
    status = (NTSTATUS)0xc0010033L;
    if (RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, tagged_child,
                                 table, NULL) || result != 0x11223344UL)
        goto done;
    status = (NTSTATUS)0xc0010034L;
    if (ZwClose(tagged_child))
        goto done;
    child_handle = NULL;
    if (RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, tagged_child,
                                 table, NULL) != STATUS_INVALID_HANDLE ||
        ZwClose(tagged_child) != STATUS_INVALID_HANDLE)
        goto done;

    table[0].name = dword_name;
    status = (NTSTATUS)0xc0010035L;
    result = 0;
    if (RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, kernel_handle,
                                 table, NULL) || result != 0x2468ace0UL)
        goto done;
    if (ZwQueryValueKey(kernel_handle, &value_name, 2, value_information,
                         sizeof(value_information), &required) ||
        required != sizeof(value_information) || value_information[0] ||
        value_information[1] != 4 || value_information[2] != sizeof(ULONG) ||
        value_information[3] != 0x2468ace0UL)
        goto done;
    if (ZwQueryValueKey(kernel_handle, &value_name, 3,
                        full_value_information, sizeof(full_value_information),
                        &required) ||
        required != 36 || *(ULONG *)&full_value_information[0] != 0 ||
        *(ULONG *)&full_value_information[4] != 4 ||
        *(ULONG *)&full_value_information[8] != 32 ||
        *(ULONG *)&full_value_information[12] != sizeof(ULONG) ||
        *(ULONG *)&full_value_information[16] !=
            sizeof(dword_name) - sizeof(USHORT) ||
        *(USHORT *)&full_value_information[20] != 'D' ||
        *(ULONG *)&full_value_information[32] != 0x2468ace0UL)
        goto done;
    memset(full_value_information, 0, sizeof(full_value_information));
    if (ZwQueryValueKey(kernel_handle, &value_name, 3,
                        full_value_information, 34, &required) !=
            (NTSTATUS)0x80000005L ||
        required != 36 || *(ULONG *)&full_value_information[8] != 32 ||
        *(USHORT *)&full_value_information[32] != 0xace0)
        goto done;
    result = 0;
    if (RtlQueryRegistryValuesEx(RTL_REGISTRY_HANDLE, process_handle,
                                 table, NULL) || result != 0x2468ace0UL)
        goto done;

    child_name.length = sizeof(absent) - sizeof(USHORT);
    child_name.maximum_length = sizeof(absent);
    child_name.buffer = absent;
    status = (NTSTATUS)0xc0010036L;
    if (ZwOpenKey(&unused_handle, KEY_QUERY_VALUE, &attributes) !=
            STATUS_OBJECT_NAME_NOT_FOUND || unused_handle)
        goto done;
    status = STATUS_SUCCESS;
done:
    if (volatile_key_handle)
        ZwDeleteKey(volatile_key_handle);
    if (existing_key_handle)
        ZwClose(existing_key_handle);
    if (volatile_key_handle)
        ZwClose(volatile_key_handle);
    if (create_parent_handle)
        ZwClose(create_parent_handle);
    if (referenced)
        ObfDereferenceObjectWithTag(referenced, 0x7465534b);
    if (unused_handle)
        ZwClose(unused_handle);
    if (child_handle)
        ZwClose(child_handle);
    if (process_handle)
        ZwClose(process_handle);
    if (kernel_handle)
        ZwClose(kernel_handle);
    return status;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    ULONG dword = 0;
    ULONG user_dword = 0;
    ULONG big_endian = 0;
    unsigned short preallocated_buffer[16] = {};
    struct unicode_string preallocated = {
        0, sizeof(preallocated_buffer), 0, preallocated_buffer
    };
    unsigned short small_buffer[2] = {};
    struct unicode_string too_small = { 0, sizeof(small_buffer), 0, small_buffer };
    struct unicode_string allocated = {};
    struct { ULONG length; ULONG type; UCHAR data[16]; } typed = {
        sizeof(typed), 0, { 0 }
    };
    ULONG default_value = 0x13579bdf;
    ULONG callback_default_count = 0;
    ULONG callback_value_count = 0;
    ULONG child_count = 0;
    unsigned short expand_buffer[32] = {};
    struct unicode_string expand = {
        0, sizeof(expand_buffer), 0, expand_buffer
    };
    struct query_table table[3] = {};
    NTSTATUS status;

    if (registry_path && registry_path->length == sizeof(USHORT) &&
        registry_path->buffer && registry_path->buffer[0] == 'T')
        return verify_mutated_registry_types();
    struct unicode_string altitude_a = {
        sizeof(registry_callback_altitude_a) - sizeof(USHORT),
        sizeof(registry_callback_altitude_a), 0, registry_callback_altitude_a
    };
    struct unicode_string altitude_b = {
        sizeof(registry_callback_altitude_b) - sizeof(USHORT),
        sizeof(registry_callback_altitude_b), 0, registry_callback_altitude_b
    };
    struct unicode_string altitude_c = {
        sizeof(registry_callback_altitude_c) - sizeof(USHORT),
        sizeof(registry_callback_altitude_c), 0, registry_callback_altitude_c
    };
    struct unicode_string callback_value_name = {
        sizeof(empty_name) - sizeof(USHORT), sizeof(empty_name), 0, empty_name
    };
    struct unicode_string callback_probe = {
        sizeof(callback_probe_name) - sizeof(USHORT),
        sizeof(callback_probe_name), 0, callback_probe_name
    };
    struct object_attributes callback_attributes = {
        sizeof(callback_attributes), NULL, &callback_value_name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL
    };
    void *callback_key = NULL;
    ULONG callback_data = 0x72657473UL;

    *(void **)((unsigned char *)driver_object + 0x68) = DriverUnload;
    status = CmRegisterCallbackEx(registry_observe_callback, &altitude_a,
                                  driver_object, (void *)1,
                                  &registry_callback_cookies[0], NULL);
    if (status)
        return (NTSTATUS)0xc001003dL;
    status = CmRegisterCallbackEx(registry_veto_callback, &altitude_b,
                                  driver_object, (void *)2,
                                  &registry_callback_cookies[1], NULL);
    if (status) {
        DriverUnload(driver_object);
        return (NTSTATUS)0xc001003eL;
    }
    status = CmRegisterCallbackEx(registry_observe_callback, &altitude_c,
                                  driver_object, (void *)3,
                                  &registry_callback_cookies[2], NULL);
    if (status) {
        DriverUnload(driver_object);
        return (NTSTATUS)0xc0010042L;
    }
    unsigned long long duplicate_cookie = 1;
    if (CmRegisterCallbackEx(registry_observe_callback, &altitude_a,
                              driver_object, (void *)1, &duplicate_cookie,
                              NULL) != (NTSTATUS)0xc01c0011L ||
        duplicate_cookie)
        return (NTSTATUS)0xc001003fL;
    callback_value_name.length = sizeof(key_path) - sizeof(USHORT);
    callback_value_name.maximum_length = sizeof(key_path);
    callback_value_name.buffer = key_path;
    if (ZwOpenKey(&callback_key, KEY_SET_VALUE,
                  &callback_attributes) || !callback_key)
        return (NTSTATUS)0xc0010040L;
    callback_value_name.length = sizeof(empty_name) - sizeof(USHORT);
    callback_value_name.maximum_length = sizeof(empty_name);
    callback_value_name.buffer = empty_name;
    status = ZwSetValueKey(callback_key, &callback_value_name, 0, 4,
                           &callback_data, sizeof(callback_data));
    if (status != STATUS_ACCESS_DENIED) {
        ZwClose(callback_key);
        return (NTSTATUS)0xc0010041L + (status & 0xff);
    }
    status = ZwDeleteValueKey(callback_key, &callback_value_name);
    if (status != STATUS_ACCESS_DENIED) {
        ZwClose(callback_key);
        return (NTSTATUS)0xc0010141L + (status & 0xff);
    }
    status = ZwSetValueKey(callback_key, &callback_probe, 0, 9,
                           &callback_data, sizeof(callback_data));
    if (status) {
        ZwClose(callback_key);
        return (NTSTATUS)0xc0010142L + (status & 0xff);
    }
    status = ZwDeleteValueKey(callback_key, &callback_probe);
    if (status) {
        ZwClose(callback_key);
        return (NTSTATUS)(0xc1000000UL | ((ULONG)status & 0x00ffffffUL));
    }
    if (registry_callback_calls != 18 ||
        registry_callback_order != 323323321123321123ULL) {
        ZwClose(callback_key);
        return (NTSTATUS)0xc0010241L + registry_callback_calls;
    }
    ZwClose(callback_key);
    if (!force_base_relocation)
        return STATUS_INVALID_PARAMETER;
    status = check_key_handles();
    if (status)
        return status;
    status = check_query_handle_lifetime();
    if (status)
        return status;

    status = RtlCheckRegistryKey(0x40000000UL,
                                 (unsigned short *)(unsigned long long)0xdead);
    if (status != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010020L;
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = dword_name;
    table[0].entry_context = &dword;
    status = RtlQueryRegistryValuesEx(0x40000000UL,
        (unsigned short *)(unsigned long long)0xdead, table, NULL);
    if (status != STATUS_INVALID_HANDLE)
        return (NTSTATUS)0xc001002eL;
    status = RtlCheckRegistryKey(0x00000100UL, key_path);
    if (status != STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010021L;
    status = RtlCheckRegistryKey(6, key_path);
    if (status != STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010022L;

    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = user_value_name;
    table[0].entry_context = &user_dword;
    status = RtlQueryRegistryValuesEx(5, user_relative_path, table, NULL);
    if (status || user_dword != 0x55667788UL)
        return (NTSTATUS)0xc0010023L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = dword_name;
    table[0].entry_context = &dword;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || dword != 0x2468ace0UL)
        return status ? status : (NTSTATUS)(0xc0010000UL | (dword & 0xffff));

    table[0].flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_REQUIRED;
    table[0].name = (unsigned short[]){0x0142, 0};
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND) {
        if (status || dword != 0x2468ace0UL)
            return (NTSTATUS)0xc0010025L;
        table[0].name = (unsigned short[]){0x0141, 0};
        dword = 0;
        status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
        if (status || dword != 0x2468ace0UL)
            return (NTSTATUS)0xc0010026L;
    }

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = string_name;
    table[0].entry_context = &too_small;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != (NTSTATUS)0xc0000023L || too_small.length != 0)
        return (NTSTATUS)0xc0010010L;
    table[0].entry_context = &preallocated;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || preallocated.length != 10 || preallocated_buffer[0] != 'h')
        return (NTSTATUS)0xc0010002L;

    table[0].name = empty_name;
    table[0].entry_context = &preallocated;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || preallocated.length != 0xfffe)
        return (NTSTATUS)0xc0010016L;

    table[0].name = string_name;
    table[0].entry_context = &allocated;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || allocated.length != 10 || !allocated.buffer)
        return (NTSTATUS)0xc0010003L;
    RtlFreeUnicodeString(&allocated);

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = binary_name;
    table[0].entry_context = &typed;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || typed.length != 8 || typed.type != 3 || typed.data[0] != 1)
        return (NTSTATUS)0xc0010004L;
    typed.length = 4;
    typed.type = 0xfeed;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != (NTSTATUS)0xc0000023L || typed.length != 4 ||
        typed.type != 0xfeed)
        return (NTSTATUS)0xc0010011L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = big_endian_name;
    table[0].entry_context = &big_endian;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || big_endian != 0x78563412UL)
        return (NTSTATUS)0xc0010030L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = link_name;
    table[0].entry_context = &typed;
    typed.length = sizeof(typed);
    typed.type = 0xfeed;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || typed.length != 6 || typed.type != REG_LINK ||
        typed.data[0] != 'x' || typed.data[2] != 'y' || typed.data[4] != 0)
        return (NTSTATUS)0xc0010031L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = full_resource_name;
    table[0].entry_context = &typed;
    typed.length = sizeof(typed);
    typed.type = 0xfeed;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || typed.length != 8 ||
        typed.type != REG_FULL_RESOURCE_DESCRIPTOR ||
        typed.data[0] != 0x91 || typed.data[7] != 0x28)
        return (NTSTATUS)0xc0010032L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = missing_name;
    table[0].entry_context = &dword;
    table[0].default_type = 4;
    table[0].default_data = &default_value;
    table[0].default_length = sizeof(default_value);
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || dword != default_value)
        return (NTSTATUS)0xc0010005L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_REQUIRED | RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = child_missing_name;
    table[0].entry_context = &dword;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND)
        return (NTSTATUS)0xc0010006L;

    table[0] = (struct query_table){ 0 };
    table[0].name = missing_name;
    table[0].query_routine = callback;
    table[0].entry_context = &callback_default_count;
    table[0].default_type = 4;
    table[0].default_data = &default_value;
    table[0].default_length = sizeof(default_value);
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || !callback_default_count)
        return (NTSTATUS)0xc0010007L;
    table[0].default_type = 0;
    table[0].default_data = NULL;
    table[0].default_length = 0;
    callback_default_count = 0;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || callback_default_count)
        return (NTSTATUS)0xc0010027L;
    table[0].flags = RTL_QUERY_REGISTRY_REQUIRED;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND || callback_default_count)
        return (NTSTATUS)0xc0010028L;

    table[0] = (struct query_table){
        .flags = RTL_QUERY_REGISTRY_DIRECT,
        .name = missing_name,
        .entry_context = &preallocated,
        .default_type = 1,
        .default_data = (unsigned short[]){'a', 'b', 0},
    };
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || preallocated.length != 4 || preallocated.buffer[0] != 'a' ||
        preallocated.buffer[1] != 'b' || preallocated.buffer[2])
        return (NTSTATUS)0xc0010029L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_NOVALUE;
    table[0].query_routine = callback;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || !novalue_count)
        return (NTSTATUS)0xc0010008L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = expand_name;
    table[0].entry_context = &expand;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010009L;
    table[0].flags |= RTL_QUERY_REGISTRY_NOEXPAND;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || expand.length == 0)
        return (NTSTATUS)0xc001000aL;

    table[0] = (struct query_table){ 0 };
    table[0].name = multi_name;
    table[0].query_routine = callback;
    table[0].entry_context = &callback_value_count;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || multi_count != 2 || callback_value_count != 2)
        return (NTSTATUS)0xc001000bL;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_SUBKEY;
    table[0].name = (unsigned short[]){ 'C','h','i','l','d',0 };
    table[1].flags = RTL_QUERY_REGISTRY_DIRECT;
    table[1].name = child_value_name;
    table[1].entry_context = &dword;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || dword != 0x11223344UL)
        return (NTSTATUS)0xc001000cL;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_SUBKEY;
    table[0].name = (unsigned short[]){ 'C','h','i','l','d',0 };
    table[1] = (struct query_table){ 0 };
    table[1].flags = RTL_QUERY_REGISTRY_TOPKEY | RTL_QUERY_REGISTRY_DIRECT;
    table[1].name = dword_name;
    table[1].entry_context = &dword;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || dword != 0x2468ace0UL)
        return (NTSTATUS)0xc0010012L;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_DIRECT | RTL_QUERY_REGISTRY_DELETE;
    table[0].name = dword_name;
    table[0].entry_context = &dword;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || dword != 0x2468ace0UL)
        return (NTSTATUS)0xc0010013L;
    table[0].flags = RTL_QUERY_REGISTRY_REQUIRED | RTL_QUERY_REGISTRY_DIRECT;
    table[0].default_type = 0;
    table[0].default_data = NULL;
    table[0].default_length = 0;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND)
        return (NTSTATUS)0xc0010014L;

    table[0] = (struct query_table){
        .flags = RTL_QUERY_REGISTRY_SUBKEY,
        .name = (unsigned short[]){ 'C','h','i','l','d',0 },
    };
    table[1] = (struct query_table){
        .flags = RTL_QUERY_REGISTRY_REQUIRED,
        .query_routine = count_child_values,
        .entry_context = &child_count,
    };
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || child_count != 2)
        return (NTSTATUS)0xc0010024L;

    table[1].flags = RTL_QUERY_REGISTRY_DELETE;
    table[1].query_routine = reject_enumerated_value;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc001002bL;
    child_count = 0;
    table[1].query_routine = count_child_values;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || child_count != 2)
        return (NTSTATUS)0xc001002cL;
    table[1].flags = RTL_QUERY_REGISTRY_REQUIRED;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND || child_count != 2)
        return (NTSTATUS)0xc001002dL;

    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_REQUIRED;
    table[0].name = missing_name;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status || child_count != 2)
        return (NTSTATUS)0xc001002aL;

    table[1] = (struct query_table){0};
    table[0] = (struct query_table){ 0 };
    table[0].flags = RTL_QUERY_REGISTRY_TYPECHECK | RTL_QUERY_REGISTRY_DIRECT;
    table[0].name = string_name;
    table[0].entry_context = &preallocated;
    table[0].default_type = (3UL << 24) | 2UL;
    status = RtlQueryRegistryValuesEx(0, key_path, table, NULL);
    if (status != STATUS_OBJECT_TYPE_MISMATCH)
        return (NTSTATUS)0xc0010015L;

    (void)expand;
    return STATUS_SUCCESS;
}
