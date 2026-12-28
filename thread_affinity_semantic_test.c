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
extern void KeSetSystemGroupAffinityThread(struct group_affinity *affinity,
                                           struct group_affinity *previous);
extern void KeRevertToUserGroupAffinityThread(struct group_affinity *previous);
extern UCHAR KfRaiseIrql(UCHAR level);
extern void KeLowerIrql(UCHAR level);

NTSTATUS DriverEntry(void *driver, void *registry_path);
void DriverUnload(void *driver);
static void *volatile driver_entry_address = (void *)DriverEntry;

static int contains(const struct group_affinity *affinity,
                    const struct processor_number *number)
{
    return affinity->group == number->group && number->number < 64 &&
           !!(affinity->mask & (1ULL << number->number));
}

static int same_affinity(const struct group_affinity *left,
                         const struct group_affinity *right)
{
    return left->mask == right->mask && left->group == right->group &&
           left->reserved[0] == right->reserved[0] &&
           left->reserved[1] == right->reserved[1] &&
           left->reserved[2] == right->reserved[2];
}

static NTSTATUS check_group_affinity(struct group_affinity *system_affinity,
                                     struct group_affinity *user_affinity,
                                     ULONG64 first, ULONG64 second,
                                     ULONG64 active)
{
    const struct group_affinity zero = {0};
    struct group_affinity request = {first | ~active, 0, {0}};
    struct group_affinity prior = {~0ULL, 1, {1, 1, 1}};
    struct group_affinity nested = {second, 0, {0}};
    struct group_affinity invalid = {second, 0xffff, {0}};
    struct group_affinity restore;
    struct processor_number current;
    UCHAR irql;
    int deferred;

    KeSetSystemGroupAffinityThread(&request, &prior);
    KeGetCurrentProcessorNumberEx(&current);
    if (!same_affinity(&prior, &zero) || request.mask != first ||
        !same_affinity(&request, system_affinity) ||
        !contains(&request, &current))
        goto fail;

    KeSetSystemGroupAffinityThread(&invalid, &restore);
    if (!same_affinity(&request, &restore) || invalid.mask != second ||
        !same_affinity(&request, system_affinity))
        goto fail;
    restore.reserved[1] = 1;
    KeRevertToUserGroupAffinityThread(&restore);
    if (!same_affinity(&request, system_affinity))
        goto fail;

    KeSetSystemGroupAffinityThread(&nested, &restore);
    KeGetCurrentProcessorNumberEx(&current);
    if (!same_affinity(&request, &restore) ||
        !same_affinity(&nested, system_affinity) || !contains(&nested, &current))
        goto fail;

    KeRevertToUserGroupAffinityThread(&restore);
    KeGetCurrentProcessorNumberEx(&current);
    if (!same_affinity(&request, system_affinity) ||
        !contains(&request, &current))
        goto fail;

    irql = KfRaiseIrql(2);
    KeSetSystemGroupAffinityThread(&nested, 0);
    KeGetCurrentProcessorNumberEx(&current);
    deferred = contains(&request, &current) &&
               same_affinity(&nested, system_affinity);
    KeLowerIrql(irql);
    KeGetCurrentProcessorNumberEx(&current);
    if (!deferred || !contains(&nested, &current))
        goto fail;

    irql = KfRaiseIrql(2);
    KeRevertToUserGroupAffinityThread(&restore);
    KeGetCurrentProcessorNumberEx(&current);
    deferred = contains(&nested, &current) &&
               same_affinity(&request, system_affinity);
    KeLowerIrql(irql);
    KeGetCurrentProcessorNumberEx(&current);
    if (!deferred || !contains(&request, &current))
        goto fail;

    KeRevertToUserGroupAffinityThread(&prior);
    KeGetCurrentProcessorNumberEx(&current);
    if (!same_affinity(user_affinity, system_affinity) ||
        !contains(user_affinity, &current))
        return (NTSTATUS)0xc0027011;

    invalid.mask = 0;
    KeSetSystemGroupAffinityThread(&invalid, &prior);
    if (!same_affinity(&prior, &zero) ||
        !same_affinity(user_affinity, system_affinity))
        goto fail;
    KeRevertToUserGroupAffinityThread(&prior);
    return 0;

fail:
    KeRevertToUserAffinityThread();
    return (NTSTATUS)0xc0027010;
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
    return check_group_affinity(system_affinity, user_affinity, selected_mask,
                                1ULL << before.number, group_zero);

fail:
    KeRevertToUserAffinityThread();
    return (NTSTATUS)0xc0027004;
}

void DriverUnload(void *driver)
{
    (void)driver;
}
