// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>
typedef int32_t NTSTATUS;
struct unicode_string {uint16_t length, maximum_length; uint32_t padding; uint16_t *buffer;};
struct attributes {
    uint32_t length;
    void *root;
    struct unicode_string *name;
    uint32_t flags;
    void *security;
    void *qos;
};
struct delete_information {void *object, *call_context, *object_context, *reserved;};
struct post_information {
    void *object;
    NTSTATUS status;
    void *pre_information;
    NTSTATUS return_status;
    void *call_context;
    void *object_context;
    void *reserved;
};
__declspec(dllimport) NTSTATUS ZwCreateKey(void **, uint32_t, struct attributes *, uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) NTSTATUS ZwOpenKey(void **, uint32_t, struct attributes *);
__declspec(dllimport) NTSTATUS ZwClose(void *);
__declspec(dllimport) NTSTATUS ZwDeleteKey(void *);
__declspec(dllimport) NTSTATUS ZwQueryKey(void *, uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) NTSTATUS ZwSetValueKey(void *, struct unicode_string *, uint32_t, uint32_t, const void *, uint32_t);
__declspec(dllimport) NTSTATUS ZwQueryValueKey(void *, struct unicode_string *, uint32_t, void *, uint32_t, uint32_t *);
__declspec(dllimport) NTSTATUS ZwDeleteValueKey(void *, struct unicode_string *);
__declspec(dllimport) NTSTATUS CmRegisterCallbackEx(void *, struct unicode_string *, void *, void *, uint64_t *, void *);
__declspec(dllimport) NTSTATUS CmUnRegisterCallback(uint64_t);
__declspec(dllimport) NTSTATUS ObReferenceObjectByHandle(void *, uint32_t, void *, uint8_t, void **, void *);
__declspec(dllimport) uintptr_t ObfDereferenceObject(void *);
static uint32_t pre_count, post_count, callback_error, callback_mode;
static void *observed_object;
static NTSTATUS observed_status;
static uint32_t marker;
static uint32_t second_marker;
static uint32_t second_calls;
static uint32_t nested;
static void *nested_handle;
static NTSTATUS callback(void *context, uintptr_t kind, void *argument)
{
    if (kind == 0) {
        struct delete_information *pre = argument;
        ++pre_count;
        if (context != &marker || !pre->object)
            callback_error = 1;
        observed_object = pre->object;
        pre->call_context = &marker;
        if (callback_mode == 1)
            return (NTSTATUS)0xc0000022;
        if (callback_mode == 2)
            return (NTSTATUS)0xc0000503;
        if (callback_mode == 4) {
            if (nested)
                callback_error = 4;
            else {
                nested = 1;
                if (ZwDeleteKey(nested_handle))
                    callback_error = 5;
                nested = 0;
            }
        }
    } else if (kind == 15) {
        struct post_information *post = argument;
        struct delete_information *pre = post->pre_information;
        ++post_count;
        if (context != &marker || post->object != observed_object || !pre ||
            post->call_context != &marker || pre->call_context || pre->object != post->object)
            callback_error = 2;
        observed_status = post->status;
        if (callback_mode == 3) {
            post->return_status = (NTSTATUS)0xc0000022;
            return (NTSTATUS)0xc0000503;
        }
    }
    return 0;
}
static NTSTATUS second_callback(void *context, uintptr_t kind, void *argument)
{
    if (kind == 0) {
        struct delete_information *pre = argument;
        if (context != &second_marker || pre->call_context)
            callback_error = 6;
        pre->call_context = &second_marker;
        ++second_calls;
    } else if (kind == 15) {
        struct post_information *post = argument;
        if (context != &second_marker || post->call_context != &second_marker ||
            !post->pre_information)
            callback_error = 7;
        ++second_calls;
    }
    return 0;
}
static void unload(void *driver) {(void)driver;}
static void (*volatile relocation_anchor)(void *) = unload;
static struct unicode_string string(uint16_t *text)
{
    uint16_t length = 0;
    while (text[length])
        ++length;
    return (struct unicode_string){length * 2, (length + 1) * 2, 0, text};
}
static NTSTATUS create(void *root, uint16_t *path, void **handle, uint32_t *disposition)
{
    struct unicode_string name = string(path);
    struct attributes attributes = {sizeof(attributes), root, &name, 0x240, 0, 0};
    return ZwCreateKey(handle, 0xf003f, &attributes, 0, 0, 1, disposition);
}
int32_t DriverEntry(void *driver, void *registry)
{
    (void)registry;
    if (relocation_anchor != unload)
        return (NTSTATUS)0xc0020600;
    *(void **)((uint8_t *)driver + 0x68) = (void *)unload;
    static uint16_t parent_path[] = u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\RegistryDeleteSemantic";
    static uint16_t leaf_name[] = u"Leaf";
    static uint16_t child_name[] = u"Child";
    static uint16_t value_text[] = u"Value";
    static uint16_t altitude_text[] = u"394512.71";
    static uint16_t second_altitude_text[] = u"394512.70";
    static uint16_t nested_name[] = u"Nested";
    struct unicode_string value = string(value_text);
    struct unicode_string altitude = string(altitude_text);
    void *parent = 0, *leaf = 0, *child = 0, *other = 0, *replacement = 0;
    uint32_t disposition, required = 0, data = 0x12345678, output[16];
    uint8_t name_before[512], name_after[512];
    uint32_t name_length = 0;
    uint64_t cookie;
    uint64_t second_cookie = 0;
    if (create(0, parent_path, &parent, &disposition) ||
        create(parent, leaf_name, &leaf, &disposition) ||
        create(leaf, child_name, &child, &disposition) ||
        ZwSetValueKey(leaf, &value, 0, 4, &data, sizeof(data)) ||
        CmRegisterCallbackEx((void *)callback, &altitude, driver, &marker, &cookie, 0))
        return (NTSTATUS)0xc0020601;
    NTSTATUS status = 0;
    if (ZwDeleteKey((void *)(uintptr_t)0x7fffff00) != (NTSTATUS)0xc0000008 ||
        pre_count || post_count)
        status = (NTSTATUS)0xc0020602;
    if (!status && (ZwDeleteKey(leaf) != (NTSTATUS)0xc0000121 ||
        observed_status != (NTSTATUS)0xc0000121 || pre_count != 1 || post_count != 1))
        status = (NTSTATUS)0xc0020603;
    if (!status && (ZwDeleteKey(child) || ZwClose(child)))
        status = (NTSTATUS)0xc0020604;
    child = 0;
    struct unicode_string name = string(leaf_name);
    struct attributes attributes = {sizeof(attributes), parent, &name, 0x240, 0, 0};
    if (!status && ZwOpenKey(&other, 0xf003f, &attributes))
        status = (NTSTATUS)0xc0020605;
    uint32_t previous_post = post_count;
    callback_mode = 1;
    if (!status && (ZwDeleteKey(leaf) != (NTSTATUS)0xc0000022 ||
        post_count != previous_post || ZwQueryValueKey(leaf, &value, 2, output, sizeof(output), &required)))
        status = (NTSTATUS)0xc0020606;
    callback_mode = 2;
    if (!status && (ZwDeleteKey(leaf) || post_count != previous_post ||
        ZwQueryValueKey(leaf, &value, 2, output, sizeof(output), &required)))
        status = (NTSTATUS)0xc0020607;
    callback_mode = 0;
    if (!status && ZwQueryKey(leaf, 3, name_before, sizeof(name_before), &name_length))
        status = (NTSTATUS)0xc0020612;
    if (!status && (ZwDeleteKey(leaf) || observed_status ||
        ZwDeleteKey(leaf) || observed_status ||
        ZwQueryValueKey(other, &value, 2, output, sizeof(output), &required) != (NTSTATUS)0xc000017c ||
        ZwQueryKey(leaf, 2, output, sizeof(output), &required) != (NTSTATUS)0xc000017c ||
        ZwSetValueKey(other, &value, 0, 4, &data, sizeof(data)) != (NTSTATUS)0xc000017c ||
        ZwDeleteValueKey(other, &value) != (NTSTATUS)0xc000017c ||
        create(leaf, child_name, &child, &disposition) != (NTSTATUS)0xc000017c))
        status = (NTSTATUS)0xc0020608;
    if (!status && (ZwQueryKey(leaf, 3, name_after, sizeof(name_after), &required) !=
        (NTSTATUS)0xc000017c || required != name_length))
        status = (NTSTATUS)0xc0020613;
    for (uint32_t index = 0; !status && index < name_length; ++index) {
        if (name_before[index] != name_after[index])
            status = (NTSTATUS)0xc0020614;
    }
    if (!status && (ZwQueryKey(leaf, 3, 0, 0, &required) != (NTSTATUS)0xc0000023 ||
        required != name_length ||
        ZwQueryKey(leaf, 3, name_after, 4, &required) != (NTSTATUS)0x80000005 ||
        required != name_length || *(uint32_t *)name_after != name_length - 4))
        status = (NTSTATUS)0xc0020615;
    void *object = 0;
    if (!status && ObReferenceObjectByHandle(other, 0, 0, 0, &object, 0))
        status = (NTSTATUS)0xc0020609;
    if (object)
        ObfDereferenceObject(object);
    if (!status && (create(parent, leaf_name, &replacement, &disposition) || disposition != 1 ||
        ZwQueryValueKey(replacement, &value, 2, output, sizeof(output), &required) != (NTSTATUS)0xc0000034 ||
        ZwQueryValueKey(other, &value, 2, output, sizeof(output), &required) != (NTSTATUS)0xc000017c))
        status = (NTSTATUS)0xc002060a;
    struct unicode_string second_altitude = string(second_altitude_text);
    if (!status && CmRegisterCallbackEx((void *)second_callback, &second_altitude,
        driver, &second_marker, &second_cookie, 0))
        status = (NTSTATUS)0xc002060d;
    callback_mode = 3;
    if (!status && (ZwDeleteKey(replacement) != (NTSTATUS)0xc0000022 ||
        second_calls != 2 ||
        ZwQueryKey(replacement, 2, output, sizeof(output), &required) != (NTSTATUS)0xc000017c))
        status = (NTSTATUS)0xc002060e;
    callback_mode = 0;
    if (replacement) {
        ZwClose(replacement);
        replacement = 0;
    }
    if (!status && (create(parent, leaf_name, &replacement, &disposition) ||
        create(parent, nested_name, &nested_handle, &disposition)))
        status = (NTSTATUS)0xc002060f;
    uint32_t previous_pre = pre_count;
    callback_mode = 4;
    if (!status && (ZwDeleteKey(replacement) || pre_count != previous_pre + 1 ||
        ZwQueryKey(nested_handle, 2, output, sizeof(output), &required) != (NTSTATUS)0xc000017c))
        status = (NTSTATUS)0xc0020610;
    callback_mode = 0;
    if (callback_error)
        status = (NTSTATUS)0xc002060b;
    if (CmUnRegisterCallback(cookie))
        status = (NTSTATUS)0xc002060c;
    if (second_cookie && CmUnRegisterCallback(second_cookie))
        status = (NTSTATUS)0xc0020611;
    if (nested_handle) {
        ZwDeleteKey(nested_handle);
        ZwClose(nested_handle);
    }
    if (replacement) {ZwDeleteKey(replacement); ZwClose(replacement);}
    if (child) {ZwDeleteKey(child); ZwClose(child);}
    if (other) ZwClose(other);
    if (leaf) {ZwDeleteKey(leaf); ZwClose(leaf);}
    if (parent) {ZwDeleteKey(parent); ZwClose(parent);}
    return status;
}
