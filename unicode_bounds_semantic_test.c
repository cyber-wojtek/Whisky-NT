// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
struct string {
    uint16_t length, capacity;
    uint32_t padding;
    const uint16_t *buffer;
};
extern uint32_t RtlInitUnicodeStringEx(struct string *, const uint16_t *);
extern uintptr_t wcsnlen(const uint16_t *, uintptr_t);
static uint16_t large[0x8000];
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

uint32_t DriverEntry(void *driver, void *registry)
{
    struct string s;
    (void)registry;
    *(void **)((unsigned char *)driver + 0x68) = (void *)anchor;
    s.padding = 123;
    if (RtlInitUnicodeStringEx(&s,0) || s.length || s.capacity || s.buffer || s.padding)
        return 0xc0080001;
    if (RtlInitUnicodeStringEx(&s,u"") || s.length || s.capacity != 2 || !s.buffer)
        return 0xc0080002;
    if (wcsnlen(0,0) || wcsnlen(u"abc",2) != 2 || wcsnlen(u"a",((uintptr_t)1 << 32)) != 1)
        return 0xc0080003;
    for (unsigned i = 0; i < 0x7ffe; ++i)
        large[i] = 0x126;
    if (RtlInitUnicodeStringEx(&s,large) || s.length != 0xfffc ||
        s.capacity != 0xfffe || s.buffer != large)
        return 0xc0080004;
    large[0x7ffe] = 1;
    s.padding = 99;
    if (RtlInitUnicodeStringEx(&s,large) != 0xc0000106 || s.length ||
        s.capacity || s.padding || s.buffer != large)
        return 0xc0080005;
    return 0;
}
