typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long long ULONG_PTR;

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    USHORT *buffer;
};

struct module_entry {
    ULONG_PTR reserved[2];
    void *image_base;
    ULONG image_size;
    ULONG flags;
    USHORT load_order_index;
    USHORT init_order_index;
    USHORT load_count;
    USHORT name_offset;
    char full_path[256];
};

struct module_information {
    ULONG count;
    ULONG padding;
    struct module_entry modules[8];
};

struct driver_object_prefix {
    unsigned char prefix[0x68];
    void (*unload)(void *);
};

__declspec(dllimport) ULONG RtlPcToFileName(
    const void *pc, struct unicode_string *destination);
__declspec(dllimport) ULONG ZwQuerySystemInformation(
    ULONG info_class, void *buffer, ULONG length, ULONG *required);

static void unload(void *driver)
{
    (void)driver;
}

ULONG DriverEntry(struct driver_object_prefix *driver, void *registry);
static void *volatile entry_address = (void *)DriverEntry;

ULONG DriverEntry(struct driver_object_prefix *driver, void *registry)
{
    static const USHORT expected[] = L"\\SystemRoot\\System32\\ntoskrnl.exe";
    struct module_information information;
    USHORT buffer[sizeof(expected) / sizeof(expected[0])];
    struct unicode_string name = {0, sizeof(buffer), buffer};
    const struct module_entry *kernel = &information.modules[0];
    const unsigned char *base;
    ULONG required;

    (void)registry;
    if (entry_address != (void *)DriverEntry)
        return 0xc0027409;
    driver->unload = unload;
    if (ZwQuerySystemInformation(11, &information, sizeof(information),
                                 &required) || !information.count)
        return 0xc0027401;
    base = kernel->image_base;
    if (!base || !kernel->image_size)
        return 0xc0027402;

    buffer[sizeof(buffer) / sizeof(buffer[0]) - 1] = 0xabcd;
    if (RtlPcToFileName(base, &name) ||
        name.length != sizeof(expected) - sizeof(expected[0]))
        return 0xc0027403;
    for (unsigned int index = 0; index < sizeof(buffer) / sizeof(buffer[0]); ++index)
        if (buffer[index] != expected[index])
            return 0xc0027404;

    buffer[1] = 0xabcd;
    name.maximum_length = sizeof(buffer[0]);
    if (RtlPcToFileName(base + kernel->image_size - 1, &name) ||
        name.length != sizeof(buffer[0]) ||
        buffer[0] != expected[0] || buffer[1] != 0xabcd)
        return 0xc0027405;

    buffer[1] = 0xabcd;
    buffer[2] = 0xabcd;
    name.maximum_length = 5;
    if (RtlPcToFileName(base, &name) || name.length != 5 ||
        buffer[0] != expected[0] || buffer[1] != expected[1] ||
        buffer[2] != (0xab00 | expected[2]))
        return 0xc0027406;

    name.length = 0x1234;
    buffer[0] = 0xabcd;
    if (RtlPcToFileName(base + kernel->image_size, &name) != 0xc0000225 ||
        name.length != 0x1234 || buffer[0] != 0xabcd)
        return 0xc0027407;
    if (RtlPcToFileName((void *)1, &name) != 0xc0000225 ||
        name.length != 0x1234 || buffer[0] != 0xabcd)
        return 0xc0027408;
    return 0;
}
