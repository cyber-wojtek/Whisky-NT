/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long NTSTATUS;

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    unsigned short *buffer;
};

struct avl_node {
    struct avl_node *parent;
    struct avl_node *left;
    struct avl_node *right;
    signed char balance;
    unsigned char reserved[7];
};

struct avl_table {
    struct avl_node root;
    void *ordered_pointer;
    ULONG which_ordered_element;
    ULONG element_count;
    ULONG depth;
    struct avl_node *restart_key;
    ULONG delete_count;
    void *compare;
    void *allocate;
    void *free;
    void *context;
};

struct item {
    int key;
    int value;
};

__declspec(dllimport) void RtlInitializeGenericTableAvl(
    struct avl_table *, int (*)(struct avl_table *, const void *, const void *),
    void *(*)(struct avl_table *, size_t),
    void (*)(struct avl_table *, void *), void *);
__declspec(dllimport) void *RtlInsertElementGenericTableAvl(
    struct avl_table *, const void *, ULONG, UCHAR *);
__declspec(dllimport) void *RtlLookupElementGenericTableAvl(
    struct avl_table *, const void *);
__declspec(dllimport) UCHAR RtlDeleteElementGenericTableAvl(
    struct avl_table *, const void *);
__declspec(dllimport) void *RtlEnumerateGenericTableAvl(
    struct avl_table *, UCHAR);

static struct avl_table table;
static void *volatile force_base_relocation = &table;
static unsigned char storage[128][64];
static UCHAR in_use[128];
static ULONG allocations;
static ULONG frees;
static int fail_allocation;
static int callback_error;
static int context_token;

static int compare(struct avl_table *candidate, const void *search,
                   const void *element)
{
    const struct item *left = search;
    const struct item *right = element;

    if (candidate != &table || !search || !element)
        callback_error = 1;
    if (left->key < right->key)
        return 0;
    if (left->key > right->key)
        return 1;
    return 2;
}

static void *allocate(struct avl_table *candidate, size_t size)
{
    unsigned int index;

    if (candidate != &table || size > sizeof(storage[0]))
        callback_error = 1;
    allocations++;
    if (fail_allocation) {
        fail_allocation = 0;
        return 0;
    }
    for (index = 0; index < 128; ++index) {
        if (!in_use[index]) {
            in_use[index] = 1;
            return storage[index];
        }
    }
    return 0;
}

static void release(struct avl_table *candidate, void *address)
{
    unsigned int index;

    if (candidate != &table)
        callback_error = 1;
    for (index = 0; index < 128; ++index) {
        if (storage[index] == address && in_use[index]) {
            in_use[index] = 0;
            frees++;
            return;
        }
    }
    callback_error = 1;
}

static int check_tree(struct avl_node *node, struct avl_node *parent,
                      int *count)
{
    int left_height;
    int right_height;
    int balance;

    if (!node)
        return 0;
    if (node->parent != parent)
        callback_error = 1;
    left_height = check_tree(node->left, node, count);
    right_height = check_tree(node->right, node, count);
    balance = right_height - left_height;
    if (balance < -1 || balance > 1 || node->balance != balance)
        callback_error = 1;
    (*count)++;
    return (left_height > right_height ? left_height : right_height) + 1;
}

static int check(int condition, int status)
{
    return condition ? 0 : status;
}

static int verify_tree(ULONG expected_count)
{
    int count = 0;
    int height;

    height = check_tree(table.root.right, (struct avl_node *)&table, &count);
    if (table.root.right && table.root.right->parent != (struct avl_node *)&table)
        callback_error = 1;
    if ((ULONG)count != expected_count || table.element_count != expected_count ||
        table.depth != (ULONG)height)
        callback_error = 1;
    return callback_error;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    static const int insertion_order[] = {
        31, 15, 47, 7, 23, 39, 55, 3, 11, 19, 27, 35, 43, 51, 59,
        1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61
    };
    const ULONG odd_count = sizeof(insertion_order) / sizeof(*insertion_order);
    const ULONG even_count = 30;
    const ULONG total_count = odd_count + even_count;
    struct item key;
    struct item *element;
    struct avl_node *cursor;
    UCHAR inserted;
    ULONG index;
    int count = 0;
    int status;

    (void)driver_object;
    (void)registry_path;
    if (force_base_relocation != &table)
        return (NTSTATUS)0xc0000010;
    RtlInitializeGenericTableAvl(&table, compare, allocate, release,
                                 &context_token);
    if (table.context != &context_token || table.root.parent != (void *)&table ||
        table.element_count || table.depth || table.restart_key)
        return (NTSTATUS)0xc0000001;

    fail_allocation = 1;
    key.key = 99;
    inserted = 1;
    if (RtlInsertElementGenericTableAvl(&table, &key, sizeof(key), &inserted) ||
        inserted || table.element_count || allocations != 1)
        return (NTSTATUS)0xc0000002;

    for (index = 0; index < odd_count; ++index) {
        key.key = insertion_order[index];
        key.value = key.key * 3;
        inserted = 0;
        element = RtlInsertElementGenericTableAvl(&table, &key, sizeof(key),
                                                   &inserted);
        if (!element || !inserted || element->key != key.key ||
            element->value != key.value || verify_tree(index + 1))
            return (NTSTATUS)0xc0000003;
    }

    for (index = 1; index <= 61; index += 2) {
        key.key = (int)index;
        element = RtlLookupElementGenericTableAvl(&table, &key);
        if (!element || element->key != key.key || element->value != key.key * 3)
            return (NTSTATUS)0xc0000004;
        inserted = 1;
        if (RtlInsertElementGenericTableAvl(&table, &key, sizeof(key),
                                             &inserted) != element || inserted)
            return (NTSTATUS)0xc0000005;
    }

    key.key = 100;
    if (RtlDeleteElementGenericTableAvl(&table, &key) || table.delete_count)
        return (NTSTATUS)0xc0000006;
    for (index = 1; index <= 61; index += 2) {
        key.key = (int)index;
        if (!RtlDeleteElementGenericTableAvl(&table, &key) ||
            verify_tree(31 - (ULONG)count - 1))
            return (NTSTATUS)0xc0000007;
        count++;
    }
    if (table.delete_count != 31 || table.element_count || table.depth ||
        frees != 31 || callback_error)
        return (NTSTATUS)0xc0000008;

    for (index = 2; index <= 60; index += 2) {
        key.key = (int)index;
        key.value = key.key * 3;
        element = RtlInsertElementGenericTableAvl(&table, &key,
                                                   sizeof(key), &inserted);
        if (!element || !inserted)
            return (NTSTATUS)0xc0000009;
    }
    for (index = 0; index < even_count; ++index) {
        element = RtlEnumerateGenericTableAvl(&table, index == 0);
        if (!element || element->key != (int)(2 * index + 2))
            return (NTSTATUS)0xc000000a;
    }
    if (RtlEnumerateGenericTableAvl(&table, 0) != 0)
        return (NTSTATUS)0xc000000b;

    /* Deleting the saved enumeration cursor must preserve forward progress. */
    *(void **)((unsigned char *)&table + 0x38) = 0;
    element = RtlEnumerateGenericTableAvl(&table, 1);
    if (!element || element->key != 2)
        return (NTSTATUS)0xc000000c;
    cursor = table.restart_key;
    key.key = element->key;
    if (!RtlDeleteElementGenericTableAvl(&table, &key) ||
        table.restart_key == cursor)
        return (NTSTATUS)0xc000000d;
    element = RtlEnumerateGenericTableAvl(&table, 0);
    if (!element || element->key != 4 || callback_error)
        return (NTSTATUS)0xc000000e;

    for (index = 4; index <= 60; index += 2) {
        key.key = (int)index;
        if (!RtlDeleteElementGenericTableAvl(&table, &key))
            return (NTSTATUS)0xc000000f;
    }
    count = 0;
    status = check_tree(table.root.right, (struct avl_node *)&table, &count);
    if (status || count || table.element_count || table.depth ||
        table.delete_count != total_count || allocations != total_count + 1 ||
        frees != total_count || callback_error)
        return (NTSTATUS)0xc0000011;
    return 0;
}
