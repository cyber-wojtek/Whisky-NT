#include <stddef.h>
#include <stdint.h>

typedef struct rtl_hash_list_entry {
    struct rtl_hash_list_entry *flink;
    struct rtl_hash_list_entry *blink;
} rtl_hash_list_entry;

typedef struct rtl_dynamic_hash_table_entry {
    rtl_hash_list_entry linkage;
    uintptr_t signature;
} rtl_dynamic_hash_table_entry;

typedef struct rtl_dynamic_hash_table_context {
    rtl_hash_list_entry *chain_head;
    rtl_hash_list_entry *prev_linkage;
    uintptr_t signature;
} rtl_dynamic_hash_table_context;

typedef struct rtl_dynamic_hash_table_enumerator {
    union {
        rtl_dynamic_hash_table_entry hash_entry;
        rtl_hash_list_entry *cur_entry;
    };
    rtl_hash_list_entry *chain_head;
    uint32_t bucket_index;
} rtl_dynamic_hash_table_enumerator;

typedef struct rtl_dynamic_hash_table {
    uint32_t flags;
    uint32_t shift;
    uint32_t table_size;
    uint32_t pivot;
    uint32_t divisor_mask;
    uint32_t num_entries;
    uint32_t non_empty_buckets;
    uint32_t num_enumerators;
    void *directory;
} rtl_dynamic_hash_table;

_Static_assert(sizeof(rtl_dynamic_hash_table_entry) == 0x18,
               "RTL hash entry ABI");
_Static_assert(sizeof(rtl_dynamic_hash_table_context) == 0x18,
               "RTL hash context ABI");
_Static_assert(sizeof(rtl_dynamic_hash_table_enumerator) == 0x28,
               "RTL hash enumerator ABI");
_Static_assert(sizeof(rtl_dynamic_hash_table) == 0x28,
               "RTL hash table ABI");

__declspec(dllimport) uint8_t RtlCreateHashTable(
    rtl_dynamic_hash_table **hash_table, uint32_t shift, uint32_t flags);
__declspec(dllimport) uint8_t RtlCreateHashTableEx(
    rtl_dynamic_hash_table **hash_table, uint32_t initial_size,
    uint32_t shift, uint32_t flags);
__declspec(dllimport) void RtlDeleteHashTable(
    rtl_dynamic_hash_table *hash_table);
__declspec(dllimport) uint8_t RtlInsertEntryHashTable(
    rtl_dynamic_hash_table *hash_table, rtl_dynamic_hash_table_entry *entry,
    uintptr_t signature, rtl_dynamic_hash_table_context *context);
__declspec(dllimport) uint8_t RtlRemoveEntryHashTable(
    rtl_dynamic_hash_table *hash_table, rtl_dynamic_hash_table_entry *entry,
    rtl_dynamic_hash_table_context *context);
__declspec(dllimport) rtl_dynamic_hash_table_entry *RtlLookupEntryHashTable(
    rtl_dynamic_hash_table *hash_table, uintptr_t signature,
    rtl_dynamic_hash_table_context *context);
__declspec(dllimport) rtl_dynamic_hash_table_entry *RtlGetNextEntryHashTable(
    rtl_dynamic_hash_table *hash_table,
    rtl_dynamic_hash_table_context *context);
__declspec(dllimport) uint8_t RtlInitEnumerationHashTable(
    rtl_dynamic_hash_table *hash_table,
    rtl_dynamic_hash_table_enumerator *enumerator);
__declspec(dllimport) rtl_dynamic_hash_table_entry *RtlEnumerateEntryHashTable(
    rtl_dynamic_hash_table *hash_table,
    rtl_dynamic_hash_table_enumerator *enumerator);
__declspec(dllimport) void RtlEndEnumerationHashTable(
    rtl_dynamic_hash_table *hash_table,
    rtl_dynamic_hash_table_enumerator *enumerator);
__declspec(dllimport) uint8_t RtlExpandHashTable(
    rtl_dynamic_hash_table *hash_table);
__declspec(dllimport) uint8_t RtlContractHashTable(
    rtl_dynamic_hash_table *hash_table);

static uint32_t hash_floor_log2(uint32_t value)
{
    uint32_t result = 0;

    while (value > 1) {
        value >>= 1;
        ++result;
    }
    return result;
}

static uint32_t hash_mix(uint32_t value)
{
    uint32_t low = value * 0x10dcdU + 1U;
    uint32_t high = value * 0x41c64e6dU + 0x3039U;

    return (high >> 16) | (low & 0xffff0000U);
}

static uint32_t hash_bucket_index(const rtl_dynamic_hash_table *hash_table,
                                 uintptr_t signature)
{
    uint32_t value = (uint32_t)signature >> (hash_table->shift & 0x1fU);
    uint32_t mixed = hash_mix(value);
    uint32_t bucket = hash_table->divisor_mask & mixed;

    if (bucket < hash_table->pivot)
        bucket = ((hash_table->divisor_mask * 2U) | 1U) & mixed;
    return bucket;
}

static rtl_hash_list_entry *hash_bucket(rtl_dynamic_hash_table *hash_table,
                                        uint32_t index)
{
    if (hash_table->table_size <= 0x80U)
        return (rtl_hash_list_entry *)hash_table->directory + index;

    uint32_t value = index + 0x80U;
    uint32_t level = hash_floor_log2(value);
    uint32_t segment_index = level - 7U;
    uint32_t offset = (1U << level) ^ value;
    rtl_hash_list_entry **directory = hash_table->directory;

    return directory[segment_index] + offset;
}

static uint32_t count_seen(rtl_dynamic_hash_table_entry *entry,
                           rtl_dynamic_hash_table_entry *first,
                           rtl_dynamic_hash_table_entry *second,
                           rtl_dynamic_hash_table_entry *third,
                           rtl_dynamic_hash_table_entry *fourth)
{
    if (entry == first)
        return 1U;
    if (entry == second)
        return 2U;
    if (entry == third)
        return 4U;
    if (entry == fourth)
        return 8U;
    return 0;
}

static uint32_t test_enumerator(
    rtl_dynamic_hash_table *hash_table,
    rtl_dynamic_hash_table_enumerator *enumerator,
    rtl_dynamic_hash_table_entry *first,
    rtl_dynamic_hash_table_entry *second,
    rtl_dynamic_hash_table_entry *third,
    rtl_dynamic_hash_table_entry *fourth)
{
    uint32_t seen = 0;
    uint32_t count = 0;
    rtl_dynamic_hash_table_entry *entry;

    while ((entry = RtlEnumerateEntryHashTable(hash_table, enumerator))) {
        uint32_t bit = count_seen(entry, first, second, third, fourth);

        if (!bit || (seen & bit))
            return UINT32_MAX;
        seen |= bit;
        ++count;
    }
    return count == 4 ? seen : UINT32_MAX;
}

static int table_is_consistent(rtl_dynamic_hash_table *hash_table)
{
    uint32_t non_empty = 0;
    uint32_t entries = 0;

    for (uint32_t index = 0; index < hash_table->table_size; ++index) {
        rtl_hash_list_entry *head = hash_bucket(hash_table, index);
        rtl_hash_list_entry *entry = head->flink;
        uint32_t traversed = 0;

        if (!head->flink || !head->blink)
            return 0;
        if (entry != head)
            ++non_empty;
        while (entry != head) {
            rtl_dynamic_hash_table_entry *hash_entry =
                (rtl_dynamic_hash_table_entry *)((uint8_t *)entry -
                    offsetof(rtl_dynamic_hash_table_entry, linkage));

            if (!entry->flink || !entry->blink ||
                entry->flink->blink != entry || entry->blink->flink != entry)
                return 0;
            if (hash_entry->signature)
                ++entries;
            if (++traversed > hash_table->num_entries +
                              hash_table->num_enumerators + 1U)
                return 0;
            entry = entry->flink;
        }
        if (head->blink->flink != head)
            return 0;
    }
    return non_empty == hash_table->non_empty_buckets &&
           entries == hash_table->num_entries;
}

uint32_t rtl_hash_semantic_test(void)
{
    rtl_dynamic_hash_table *hash_table = NULL;
    rtl_dynamic_hash_table_entry first = {0};
    rtl_dynamic_hash_table_entry duplicate = {0};
    rtl_dynamic_hash_table_entry third = {0};
    rtl_dynamic_hash_table_entry split_entry = {0};
    rtl_dynamic_hash_table_context context = {0};
    rtl_dynamic_hash_table_enumerator enumerator1 = {0};
    rtl_dynamic_hash_table_enumerator enumerator2 = {0};
    uint32_t seen1;
    uint32_t seen2;

    if (!RtlCreateHashTable(&hash_table, 0, 0) || !hash_table)
        return 1;
    if (hash_table->flags != 1 || hash_table->shift ||
        hash_table->table_size != 0x80 || hash_table->pivot ||
        hash_table->divisor_mask != 0x7f || hash_table->num_entries ||
        hash_table->non_empty_buckets || hash_table->num_enumerators ||
        !table_is_consistent(hash_table))
        return 2;
    if (RtlContractHashTable(hash_table))
        return 3;

    rtl_dynamic_hash_table *invalid_table = NULL;
    if (RtlCreateHashTableEx(&invalid_table, 0, 0, 0) || invalid_table ||
        RtlCreateHashTableEx(&invalid_table, 0x7f, 0, 0) || invalid_table ||
        RtlCreateHashTableEx(&invalid_table, 0x81, 0, 0) || invalid_table ||
        RtlCreateHashTableEx(&invalid_table, 0x800000, 0, 0) || invalid_table)
        return 4;

    if (!RtlInsertEntryHashTable(hash_table, &first, 0x42, NULL) ||
        !RtlInsertEntryHashTable(hash_table, &duplicate, 0x42, NULL) ||
        !RtlInsertEntryHashTable(hash_table, &third, 0x43, NULL) ||
        hash_table->num_entries != 3 || !table_is_consistent(hash_table))
        return 5;
    if (RtlLookupEntryHashTable(hash_table, 0x42, &context) != &duplicate ||
        context.signature != 0x42 ||
        RtlGetNextEntryHashTable(hash_table, &context) != &first ||
        RtlGetNextEntryHashTable(hash_table, &context) != NULL)
        return 6;

    context = (rtl_dynamic_hash_table_context){0};
    if (RtlLookupEntryHashTable(hash_table, 0x44, &context) ||
        context.signature != 0x44 ||
        !RtlInsertEntryHashTable(hash_table, &split_entry, 0x44, &context))
        return 7;
    if (hash_table->num_entries != 4 ||
        RtlLookupEntryHashTable(hash_table, 0x44, NULL) != &split_entry ||
        !table_is_consistent(hash_table))
        return 8;

    if (!RtlInitEnumerationHashTable(hash_table, &enumerator1) ||
        !RtlInitEnumerationHashTable(hash_table, &enumerator2) ||
        hash_table->num_enumerators != 2 || RtlExpandHashTable(hash_table) ||
        RtlContractHashTable(hash_table) || !table_is_consistent(hash_table))
        return 9;
    seen1 = test_enumerator(hash_table, &enumerator1,
                            &first, &duplicate, &third, &split_entry);
    seen2 = test_enumerator(hash_table, &enumerator2,
                            &first, &duplicate, &third, &split_entry);
    if (seen1 != 15 || seen2 != 15)
        return 10;
    RtlEndEnumerationHashTable(hash_table, &enumerator1);
    RtlEndEnumerationHashTable(hash_table, &enumerator2);
    if (hash_table->num_enumerators || hash_table->num_entries != 4 ||
        !table_is_consistent(hash_table))
        return 11;

    context = (rtl_dynamic_hash_table_context){0};
    if (!RtlRemoveEntryHashTable(hash_table, &split_entry, &context) ||
        context.signature != 0x44 || hash_table->num_entries != 3 ||
        !RtlRemoveEntryHashTable(hash_table, &duplicate, NULL) ||
        RtlLookupEntryHashTable(hash_table, 0x42, NULL) != &first ||
        RtlGetNextEntryHashTable(hash_table, &context) ||
        !table_is_consistent(hash_table))
        return 12;
    if (!RtlRemoveEntryHashTable(hash_table, &third, NULL) ||
        !RtlRemoveEntryHashTable(hash_table, &first, NULL) ||
        hash_table->num_entries || hash_table->non_empty_buckets ||
        !table_is_consistent(hash_table))
        return 13;
    RtlDeleteHashTable(hash_table);

    {
        rtl_dynamic_hash_table external_table = {0};
        rtl_dynamic_hash_table *external_pointer = &external_table;

        if (!RtlCreateHashTableEx(&external_pointer, 0x100, 3, 0))
            return 21;
        if (external_pointer != &external_table)
            return 22;
        if (external_table.flags != 0 || external_table.shift != 3 ||
            external_table.table_size != 0x100 ||
            external_table.divisor_mask != 0xff)
            return 23;
        if (!table_is_consistent(&external_table))
            return 24;
        RtlDeleteHashTable(&external_table);
        if (external_table.table_size != 0x100 || external_table.flags)
            return 15;
    }

    {
        rtl_dynamic_hash_table *empty_table = NULL;

        if (!RtlCreateHashTable(&empty_table, 0, 0) ||
            !RtlExpandHashTable(empty_table) ||
            empty_table->table_size != 0x81 ||
            empty_table->non_empty_buckets ||
            !table_is_consistent(empty_table) ||
            !RtlContractHashTable(empty_table) ||
            empty_table->table_size != 0x80 ||
            empty_table->non_empty_buckets ||
            !table_is_consistent(empty_table))
            return 16;
        RtlDeleteHashTable(empty_table);
    }

    {
        rtl_dynamic_hash_table *split_table = NULL;
        uint32_t signature;
        uint32_t candidate;

        if (!RtlCreateHashTable(&split_table, 0, 0))
            return 17;
        for (candidate = 1; candidate < 0x10000; ++candidate)
            if ((hash_mix(candidate) & 0xffU) == 0x80U)
                break;
        if (candidate == 0x10000)
            return 18;
        signature = candidate;
        if (hash_bucket_index(split_table, signature) != 0 ||
            !RtlInsertEntryHashTable(split_table, &split_entry,
                                     signature, NULL) ||
            !RtlExpandHashTable(split_table) ||
            split_table->table_size != 0x81 || split_table->pivot != 1 ||
            hash_bucket_index(split_table, signature) != 0x80 ||
            hash_bucket(split_table, 0x80)->flink != &split_entry.linkage ||
            RtlLookupEntryHashTable(split_table, signature, NULL) !=
                &split_entry || !table_is_consistent(split_table))
            return 19;
        if (!RtlContractHashTable(split_table) ||
            split_table->table_size != 0x80 || split_table->pivot ||
            RtlLookupEntryHashTable(split_table, signature, NULL) !=
                &split_entry || !table_is_consistent(split_table))
            return 20;
        RtlDeleteHashTable(split_table);
    }

    return 0;
}
