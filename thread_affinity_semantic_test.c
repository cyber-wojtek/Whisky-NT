typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long long ULONG64;
typedef long NTSTATUS;

struct processor_number {
    USHORT group;
    UCHAR number;
    UCHAR reserved;
};

struct group_affinity {
    ULONG64 mask;
    USHORT group;
    USHORT reserved[3];
};

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    void *buffer;
};

struct driver_object_prefix {
    USHORT type;
    USHORT size;
    ULONG padding;
    void *device_object;
    ULONG flags;
    ULONG padding2;
    void *driver_start;
    ULONG driver_size;
    ULONG padding3;
    void *driver_section;
    void *driver_extension;
    struct unicode_string driver_name;
    void *hardware_database;
    void *fast_io_dispatch;
    void *driver_init;
    void *driver_start_io;
    void (*driver_unload)(void *driver);
};

_Static_assert(__builtin_offsetof(struct driver_object_prefix, driver_unload) == 0x68,
               "DRIVER_OBJECT.DriverUnload offset");

extern void *KeGetCurrentThread(void);
extern ULONG KeGetCurrentProcessorNumberEx(struct processor_number *number);
extern ULONG64 KeQueryGroupAffinity(USHORT group);
extern void KeSetSystemAffinityThread(ULONG64 affinity);
extern void KeRevertToUserAffinityThread(void);

NTSTATUS DriverEntry(void *driver, void *registry_path);
void DriverUnload(void *driver);
static void *volatile driver_entry_address = (void *)DriverEntry;

static int contains(const struct group_affinity *affinity,
                    const struct processor_number *number)
{
    return affinity->group == number->group && number->number < 64 &&
           !!(affinity->mask & (1ULL << number->number));
}

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    struct processor_number before;
    struct processor_number selected;
    struct processor_number restored;
    struct group_affinity *user_affinity;
    struct group_affinity *system_affinity;
    ULONG64 group_zero = KeQueryGroupAffinity(0);
    ULONG64 selected_mask;
    unsigned int cpu;
    void *thread;

    (void)driver;
    (void)registry_path;
    if (driver_entry_address != (void *)DriverEntry)
        return (NTSTATUS)0xc0027005;
    ((struct driver_object_prefix *)driver)->driver_unload = DriverUnload;
    before.group = before.number = before.reserved = 0;
    selected.group = selected.number = selected.reserved = 0;
    restored.group = restored.number = restored.reserved = 0;
    if (!group_zero)
        return (NTSTATUS)0xc0027001;
    KeGetCurrentProcessorNumberEx(&before);
    if (before.group != 0 || before.number >= 64 ||
        !(group_zero & (1ULL << before.number)))
        return (NTSTATUS)0xc0027002;

    thread = KeGetCurrentThread();
    user_affinity = (struct group_affinity *)((UCHAR *)thread + 0x228);
    system_affinity = (struct group_affinity *)((UCHAR *)thread + 0x240);
    if (user_affinity->group != 0 || !user_affinity->mask ||
        !(user_affinity->mask & (1ULL << before.number)))
        return (NTSTATUS)0xc0027006;
    selected_mask = 1ULL << before.number;
    for (cpu = 0; cpu < 64; ++cpu) {
        if (cpu != before.number && (user_affinity->mask & (1ULL << cpu))) {
            selected_mask = 1ULL << cpu;
            break;
        }
    }

    KeSetSystemAffinityThread(selected_mask);
    if (system_affinity->group != 0 || system_affinity->mask != selected_mask ||
        !user_affinity->mask)
        goto fail;
    KeGetCurrentProcessorNumberEx(&selected);
    if (selected.group != 0 || !(selected_mask & (1ULL << selected.number)))
        goto fail;

    KeRevertToUserAffinityThread();
    KeGetCurrentProcessorNumberEx(&restored);
    if (system_affinity->group != user_affinity->group ||
        system_affinity->mask != user_affinity->mask ||
        !contains(user_affinity, &restored))
        return (NTSTATUS)0xc0027003;
    return 0;

fail:
    KeRevertToUserAffinityThread();
    return (NTSTATUS)0xc0027004;
}

void DriverUnload(void *driver)
{
    (void)driver;
}
