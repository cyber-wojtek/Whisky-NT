// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef uintptr_t handle_t;
typedef uint32_t status_t;
extern status_t ZwOpenProcessTokenEx(handle_t, uint32_t, uint32_t, handle_t *);
extern status_t ZwOpenThreadTokenEx(handle_t, uint32_t, uint8_t, uint32_t, handle_t *);
extern status_t ZwQueryInformationToken(handle_t, uint32_t, void *, uint32_t, uint32_t *);
extern status_t ZwClose(handle_t);

static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

struct token_user {
    uintptr_t sid;
    uint32_t attributes, padding;
    uint32_t data[3], guard;
};

static status_t query_primary(handle_t token)
{
    struct token_user user;
    uint32_t length = 0, type = 0;

    if (ZwQueryInformationToken(token, 8, &type, sizeof(type), &length) ||
        type != 1 || length != 4)
        return 0xc0060002;
    user.guard = 0x55aaddff;
    user.sid = 0;
    if (ZwQueryInformationToken(token, 1, &user, 27, &length) != 0xc0000023 ||
        length != 28 || user.sid || user.guard != 0x55aaddff)
        return 0xc0060003;
    if (ZwQueryInformationToken(token, 1, &user, 28, &length) ||
        length != 28 || user.sid != (uintptr_t)user.data || user.attributes ||
        user.data[0] != 0x101 || user.data[1] != 0x05000000 ||
        user.data[2] != 18 || user.guard != 0x55aaddff)
        return 0xc0060004;
    if (ZwQueryInformationToken(token, 9, &type, 4, &length) != 0xc0000003)
        return 0xc0060005;
    return 0;
}

status_t DriverEntry(void *driver, void *registry)
{
    handle_t token = 0;
    uint32_t length, type;
    status_t result;
    (void)registry;
    *(void **)((unsigned char *)driver + 0x68) = (void *)anchor;
    if (ZwOpenProcessTokenEx((handle_t)-1, 8, 0x200, &token) || !token)
        return 0xc0060001;
    result = query_primary(token);
    if (ZwClose(token))
        return 0xc0060006;
    if (result)
        return result;
    if (ZwQueryInformationToken(token, 8, &type, 4, &length) != 0xc0000008)
        return 0xc0060007;
    if (ZwOpenThreadTokenEx((handle_t)-2, 8, 1, 0x200, &token) != 0xc000007c)
        return 0xc0060008;
    return 0;
}
