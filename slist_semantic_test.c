typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xc0000001L)
#define STATUS_SLIST_TEST_FAILURE ((NTSTATUS)0xc0010000L)

struct __declspec(align(16)) slist_header {
    unsigned long long sequence_and_depth;
    unsigned long long next_entry;
};

struct __declspec(align(16)) slist_entry {
    void *next;
    unsigned char reserved[8];
};

struct __declspec(align(16)) npaged_lookaside_list {
    struct slist_header list_head;
    unsigned short depth;
    unsigned short maximum_depth;
    unsigned long counters[4];
    unsigned long flags;
    unsigned long tag;
    unsigned long size;
    void *allocate;
    void *free;
    unsigned char global_entry[16];
    unsigned long last_total_allocates;
    unsigned long last_allocate_misses;
    unsigned long long reserved;
};

static_assert(sizeof(struct slist_header) == 16, "SLIST_HEADER layout");
static_assert(sizeof(struct slist_entry) == 16, "SLIST_ENTRY layout");
static_assert(sizeof(struct npaged_lookaside_list) == 0x60,
              "NPAGED_LOOKASIDE_LIST layout");

__declspec(dllimport) void InitializeSListHead(void *head);
__declspec(dllimport) void *ExpInterlockedPushEntrySList(void *head,
                                                          void *entry);
__declspec(dllimport) void *ExpInterlockedPopEntrySList(void *head);
__declspec(dllimport) USHORT ExQueryDepthSList(void *head);
__declspec(dllimport) void ExInitializeNPagedLookasideList(
    void *list, void *allocate, void *free, ULONG flags,
    unsigned long long size, ULONG tag, USHORT depth);
__declspec(dllimport) void ExDeleteNPagedLookasideList(void *list);
__declspec(dllimport) void *ExAllocateFromNPagedLookasideList(void *list);
__declspec(dllimport) void ExFreeToNPagedLookasideList(void *list,
                                                       void *entry);

void *native_slist_push(void *head, void *entry);
void *native_slist_pop(void *head);

static struct slist_header mixed_head;
static struct slist_entry mixed_entries[3];
static struct npaged_lookaside_list test_lookaside;
static void *test_entries[257];

static int test_mixed_slist_operations(void)
{
    struct slist_header *head = &mixed_head;
    struct slist_entry *first = &mixed_entries[0];
    struct slist_entry *second = &mixed_entries[1];
    struct slist_entry *third = &mixed_entries[2];
    unsigned long long header;

    InitializeSListHead(head);
    if (native_slist_push(head, first) != 0)
        return 1;
    if (ExpInterlockedPopEntrySList(head) != first)
        return 2;

    if (ExpInterlockedPushEntrySList(head, second) != 0)
        return 3;
    if (native_slist_pop(head) != second)
        return 4;

    ExpInterlockedPushEntrySList(head, second);
    ExpInterlockedPushEntrySList(head, third);
    if (native_slist_pop(head) != third)
        return 5;
    if (ExpInterlockedPopEntrySList(head) != second)
        return 6;
    if (ExpInterlockedPopEntrySList(head) != 0)
        return 7;
    if (ExQueryDepthSList(head) != 0)
        return 8;

    header = head->sequence_and_depth;
    if ((USHORT)header != 0 || (USHORT)(header >> 16) != 4)
        return 9;
    return 0;
}

static int test_lookaside_capacity(void)
{
    struct npaged_lookaside_list *lookaside = &test_lookaside;
    unsigned int index;

    ExInitializeNPagedLookasideList(lookaside, 0, 0, 0, 0x40,
                                    0x4c534c53, 4);
    if (lookaside->maximum_depth != 0x100)
        return 20;

    for (index = 0; index < 257; ++index) {
        test_entries[index] = ExAllocateFromNPagedLookasideList(lookaside);
        if (!test_entries[index]) {
            ExDeleteNPagedLookasideList(lookaside);
            return 21;
        }
    }
    for (index = 0; index < 257; ++index)
        ExFreeToNPagedLookasideList(lookaside, test_entries[index]);
    if (ExQueryDepthSList(&lookaside->list_head) != 0x100) {
        ExDeleteNPagedLookasideList(lookaside);
        return 22;
    }

    for (index = 0; index < 256; ++index) {
        unsigned int prior;

        test_entries[index] = ExAllocateFromNPagedLookasideList(lookaside);
        if (!test_entries[index]) {
            ExDeleteNPagedLookasideList(lookaside);
            return 23;
        }
        for (prior = 0; prior < index; ++prior) {
            if (test_entries[prior] == test_entries[index]) {
                ExDeleteNPagedLookasideList(lookaside);
                return 24;
            }
        }
    }
    if (ExQueryDepthSList(&lookaside->list_head) != 0) {
        ExDeleteNPagedLookasideList(lookaside);
        return 25;
    }

    for (index = 0; index < 256; ++index)
        ExFreeToNPagedLookasideList(lookaside, test_entries[index]);
    ExDeleteNPagedLookasideList(lookaside);
    return 0;
}

static void DriverUnload(void *driver_object)
{
    (void)driver_object;
}

static void (*volatile relocated_unload_target)(void *) = DriverUnload;

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    int result;

    (void)driver_object;
    (void)registry_path;
    *(void (**)(void *))((unsigned char *)driver_object + 0x68) =
        relocated_unload_target;
    result = test_mixed_slist_operations();
    if (result)
        return STATUS_SLIST_TEST_FAILURE | result;
    result = test_lookaside_capacity();
    if (result)
        return STATUS_SLIST_TEST_FAILURE | result;
    return STATUS_SUCCESS;
}
