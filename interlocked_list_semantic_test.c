#include <stdint.h>

#define NULL ((void *)0)

typedef uint8_t UCHAR;
typedef uint64_t ULONG_PTR;
typedef int32_t NTSTATUS;

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY;

typedef struct _DRIVER_OBJECT {
    UCHAR padding[0x68];
    void (*DriverUnload)(struct _DRIVER_OBJECT *driver);
} DRIVER_OBJECT;

__declspec(dllimport) void KeInitializeSpinLock(ULONG_PTR *spin_lock);
__declspec(dllimport) LIST_ENTRY *ExInterlockedInsertTailList(
    LIST_ENTRY *list_head, LIST_ENTRY *list_entry, ULONG_PTR *spin_lock);
__declspec(dllimport) LIST_ENTRY *ExInterlockedRemoveHeadList(
    LIST_ENTRY *list_head, ULONG_PTR *spin_lock);

static LIST_ENTRY list_head;
static LIST_ENTRY first_entry;
static LIST_ENTRY second_entry;
static ULONG_PTR list_lock;
static volatile LIST_ENTRY *list_anchor = &list_head;

static void interlocked_list_unload(DRIVER_OBJECT *driver)
{
    (void)driver;
}

static int list_matches_two_entries(void)
{
    return list_head.Flink == &first_entry &&
           list_head.Blink == &second_entry &&
           first_entry.Flink == &second_entry &&
           first_entry.Blink == &list_head &&
           second_entry.Flink == &list_head &&
           second_entry.Blink == &first_entry;
}

NTSTATUS DriverEntry(DRIVER_OBJECT *driver, void *registry_path)
{
    LIST_ENTRY *previous;

    (void)registry_path;
    if (list_anchor != &list_head)
        return (NTSTATUS)0xc0000003;
    list_head.Flink = &list_head;
    list_head.Blink = &list_head;
    first_entry.Flink = NULL;
    first_entry.Blink = NULL;
    second_entry.Flink = NULL;
    second_entry.Blink = NULL;
    KeInitializeSpinLock(&list_lock);
    previous = ExInterlockedInsertTailList(&list_head, &first_entry,
                                           &list_lock);
    if (previous || list_lock || list_head.Flink != &first_entry ||
        list_head.Blink != &first_entry || first_entry.Flink != &list_head ||
        first_entry.Blink != &list_head)
        return (NTSTATUS)0xc0000001;
    previous = ExInterlockedInsertTailList(&list_head, &second_entry,
                                           &list_lock);
    if (previous != &first_entry || list_lock || !list_matches_two_entries())
        return (NTSTATUS)0xc0000002;
    if (ExInterlockedRemoveHeadList(&list_head, &list_lock) != &first_entry ||
        list_lock || list_head.Flink != &second_entry ||
        list_head.Blink != &second_entry ||
        second_entry.Flink != &list_head || second_entry.Blink != &list_head)
        return (NTSTATUS)0xc0000004;
    if (ExInterlockedRemoveHeadList(&list_head, &list_lock) != &second_entry ||
        list_lock || list_head.Flink != &list_head ||
        list_head.Blink != &list_head ||
        ExInterlockedRemoveHeadList(&list_head, &list_lock) != NULL ||
        list_lock)
        return (NTSTATUS)0xc0000005;
    driver->DriverUnload = interlocked_list_unload;
    return 0;
}
