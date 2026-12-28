/* SPDX-License-Identifier: GPL-2.0 */
static const unsigned char provider_irql = 0xd4;
static const unsigned char *volatile irql_source = &provider_irql;

unsigned char KeGetCurrentIrql(void)
{
    return *irql_source;
}

unsigned long ProviderOrdinal(unsigned long argument)
{
    return argument ^ 0x41b30312UL;
}

#include "module_import_callback_test.h"

static unsigned long add_arguments(unsigned long a, unsigned long b,
    unsigned long c, unsigned long d, unsigned long e, unsigned long f)
{
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f;
}

static unsigned long pack_arguments(unsigned long a, unsigned long b,
    unsigned long c, unsigned long d, unsigned long e, unsigned long f)
{
    return a | (b << 4) | (c << 8) | (d << 12) | (e << 16) | (f << 20);
}

provider_callback ProviderSelect(unsigned long index)
{
    static const provider_callback choices[] = { add_arguments, pack_arguments };

    return index < 2 ? choices[index] : 0;
}
