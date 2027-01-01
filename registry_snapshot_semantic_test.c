// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uintptr_t handle_t;
typedef uint32_t status_t;
struct name { uint16_t length, capacity; uint32_t padding; const uint16_t *text; };
struct attributes {
    uint32_t length, padding;
    handle_t root;
    const struct name *name;
    uint32_t flags, reserved;
    void *sd, *qos;
};
extern status_t ZwOpenKey(handle_t *, uint32_t, const struct attributes *);
extern status_t ZwQueryKey(handle_t, uint32_t, void *, uint32_t, uint32_t *);
extern status_t ZwQueryValueKey(handle_t, const struct name *, uint32_t,
                               void *, uint32_t, uint32_t *);
extern status_t ZwClose(handle_t);
#define NAME(text) { sizeof(text) - 2, sizeof(text), 0, text }
static const struct name selected = NAME(u"\\Registry\\Machine\\System\\Select");
static const struct name active = NAME(u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Lsa");
static const struct name original = NAME(u"\\Registry\\Machine\\System\\ControlSet001\\Control\\Lsa");
static const struct name created = NAME(u"\\Registry\\Machine\\System\\ControlSet004\\Control\\Lsa");
static const struct name current_value = NAME(u"Current");
static const struct name crash = NAME(u"CrashOnAuditFail");
static const struct name bounds = NAME(u"Bounds");
static const struct name extra = NAME(u"WhiskyTransient");
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static status_t open_key(const struct name *path, handle_t *key)
{
    const struct attributes attr = {sizeof(attr),0,0,path,0x240,0,0,0};
    return ZwOpenKey(key,0x20019,&attr);
}

static int check_value(handle_t key, const struct name *value, uint32_t type,
                       uint32_t size, uint32_t first, uint32_t second)
{
    uint32_t out[5], required = 0;
    return ZwQueryValueKey(key,value,2,out,sizeof(out),&required) ||
        required != 12 + size || out[1] != type || out[2] != size ||
        out[3] != first || (size == 8 && out[4] != second);
}

static status_t check_lsa(const struct name *path)
{
    handle_t key = 0;
    uint64_t info[12];
    uint32_t required = 0;
    status_t result = 0;

    if (open_key(path,&key))
        return 0xc0930010;
    if (check_value(key,&crash,4,4,2,0))
        result = 0xc0930011;
    else if (check_value(key,&bounds,3,8,90,50))
        result = 0xc0930012;
    else if (ZwQueryKey(key,0,info,sizeof(info),&required) ||
             required < 16 || info[0] != UINT64_C(132456789012345678))
        result = 0xc0930013;
    else if (ZwQueryValueKey(key,&extra,2,info,sizeof(info),&required) != 0xc0000034)
        result = 0xc0930014;
    if (ZwClose(key) && !result)
        result = 0xc0930015;
    return result;
}

status_t DriverEntry(void *driver, void *registry)
{
    handle_t key = 0;
    status_t status;
    (void)registry;
    *(void **)((uint8_t *)driver + 0x68) = (void *)anchor;
    if (open_key(&selected,&key))
        return 0xc0930001;
    status = check_value(key,&current_value,4,4,1,0);
    if (ZwClose(key) || status)
        return 0xc0930002;
    status = check_lsa(&active);
    if (status)
        return status;
    status = check_lsa(&original);
    if (status)
        return status + 0x10;
    key = 0;
    status = open_key(&created,&key);
    if (!status) {
        ZwClose(key);
        return 0xc0930003;
    }
    if (status != 0xc000003a && status != 0xc0000034)
        return 0xc0930004;
    return 0;
}
