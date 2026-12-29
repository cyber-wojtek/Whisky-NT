typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long long ULONGLONG;

struct efi_guid {
    ULONG data1;
    USHORT data2;
    USHORT data3;
    unsigned char data4[8];
};

struct driver_object_prefix {
    unsigned char prefix[0x68];
    void (*unload)(void *);
};

__declspec(dllimport) ULONG NtGetEnvironmentVariableEx(
    const USHORT *, const struct efi_guid *, void *, ULONG *, ULONG *);
__declspec(dllimport) ULONG NtQueryEnvironmentVariableInfoEx(
    ULONG, ULONGLONG *, ULONGLONG *, ULONGLONG *);

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(void *) = unload;

ULONG DriverEntry(struct driver_object_prefix *driver, void *registry)
{
    static const USHORT boot_order[] = L"BootOrder";
    static const USHORT missing_name[] = L"WhiskyMissingVariable";
    static const struct efi_guid global_guid = {
        0x8be4df61, 0x93ca, 0x11d2, {0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
    };
    unsigned char short_value = 0xa5;
    ULONG size = 0, attributes = 0;
    ULONGLONG storage = 11, remaining = 22, maximum = 33;
    ULONG status;

    (void)registry;
    driver->unload = unload_pointer;

#ifdef WHISKY_EFI_TEST_UNAVAILABLE
    size = 1;
    status = NtGetEnvironmentVariableEx(boot_order, &global_guid, &short_value, &size, &attributes);
    if (status != 0xc0000002 || size != 1 || attributes || short_value != 0xa5)
        return 0xc0027509;
    status = NtQueryEnvironmentVariableInfoEx(7, &storage, &remaining, &maximum);
    if (status != 0xc0000002 || storage != 11 || remaining != 22 || maximum != 33)
        return 0xc002750a;
#else
    unsigned char full_value[256], optional_value[256];
    ULONG required_size;

    status = NtGetEnvironmentVariableEx(boot_order, &global_guid, 0, &size, &attributes);
    if (status != 0xc0000023 || size <= 1 || size > sizeof(full_value) || size % 2)
        return 0xc0027501;
    required_size = size;

    size = 1;
    status = NtGetEnvironmentVariableEx(boot_order, &global_guid, &short_value, &size, &attributes);
    if (status != 0xc0000023 || size != required_size || short_value != 0xa5)
        return 0xc0027504;

    size = sizeof(full_value);
    attributes = 0;
    status = NtGetEnvironmentVariableEx(boot_order, &global_guid, full_value, &size, &attributes);
    if (status || size != required_size || attributes != 7)
        return 0xc0027505;

    size = required_size;
    status = NtGetEnvironmentVariableEx(boot_order, &global_guid, optional_value, &size, 0);
    if (status || size != required_size)
        return 0xc0027502;
    for (ULONG i = 0; i < size; ++i)
        if (optional_value[i] != full_value[i])
            return 0xc0027503;

    size = 1;
    status = NtGetEnvironmentVariableEx(missing_name, &global_guid, &short_value, &size, 0);
    if (status != 0xc0000100 || size != 1 || short_value != 0xa5)
        return 0xc0027506;

    status = NtQueryEnvironmentVariableInfoEx(0, &storage, &remaining, &maximum);
    if (status != 0xc000000d || storage != 11 || remaining != 22 || maximum != 33)
        return 0xc0027507;
    status = NtQueryEnvironmentVariableInfoEx(1, &storage, &remaining, &maximum);
    if (status || !storage || remaining > storage || !maximum || maximum > storage)
        return 0xc0027508;
#endif
    return 0;
}
