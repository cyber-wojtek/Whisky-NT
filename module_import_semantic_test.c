/* SPDX-License-Identifier: GPL-2.0 */
__declspec(dllimport) unsigned char KeGetCurrentIrql(void);
__declspec(dllimport) unsigned long ProviderOrdinal(unsigned long argument);

#include "module_import_callback_test.h"

__declspec(dllimport) provider_callback ProviderSelect(unsigned long index);
static provider_callback volatile selected;

__declspec(noinline) static unsigned long tail_dispatch(unsigned long a,
    unsigned long b, unsigned long c, unsigned long d, unsigned long e,
    unsigned long f)
{
    __attribute__((musttail)) return selected(a, b, c, d, e, f);
}

static void *volatile entry_context = (void *)&entry_context;

long DriverEntry(void *driver_object, void *registry_path)
{
    (void)driver_object;
    (void)registry_path;

    if (entry_context != (void *)&entry_context)
        return (long)0xc0010030L;
    if (KeGetCurrentIrql() != 0xd4)
        return (long)0xc0010031L;
    if (ProviderOrdinal(0x67dc7ca8UL) != 0x266f7fbaUL)
        return (long)0xc0010032L;
    if (ProviderSelect(2))
        return (long)0xc0010033L;
    for (unsigned index = 0; index < 2; ++index) {
        unsigned long expected = index ? 0x654321UL : 91UL;

        selected = ProviderSelect(index);
        if (!selected || selected(1, 2, 3, 4, 5, 6) != expected)
            return (long)0xc0010034L;
        if (tail_dispatch(1, 2, 3, 4, 5, 6) != expected)
            return (long)0xc0010035L;
    }
    return 0;
}
