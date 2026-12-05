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
