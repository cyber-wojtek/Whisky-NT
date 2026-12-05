/* SPDX-License-Identifier: GPL-2.0 */
__declspec(dllimport) unsigned char KeGetCurrentIrql(void);
__declspec(dllimport) unsigned long ProviderOrdinal(unsigned long argument);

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
    return 0;
}
