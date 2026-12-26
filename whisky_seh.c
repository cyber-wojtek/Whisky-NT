// SPDX-License-Identifier: GPL-2.0
#include <linux/list.h>
#include <linux/overflow.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <asm/thread_info.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include "whisky_seh.h"

extern void whisky_nt_seh_use_import_caller(
    struct whisky_seh_context *context);
extern void whisky_nt_seh_restore_import_caller(
    struct whisky_seh_context *context);
extern void whisky_nt_seh_retire_imports(
    const struct whisky_seh_context *context);
extern void whisky_nt_seh_exception_exit(void);
extern void whisky_nt_seh_exception_resume(void);

__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExCapturedImpl(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history);

struct whisky_seh_image {
    struct list_head node;
    struct rcu_head rcu;
    void *mapping;
    struct whisky_seh_runtime_function *table;
    u32 count;
    u64 base;
    u64 limit;
};

struct whisky_seh_table {
    struct list_head node;
    struct rcu_head rcu;
    struct whisky_seh_runtime_function *table;
    u32 count;
    u64 base;
    u64 limit;
    u64 identifier;
    u32 length;
    void *callback;
    void *callback_image;
    void *context;
    atomic_t active;
    refcount_t refs;
    wait_queue_head_t rundown;
    bool callback_table;
    bool sorted_table;
    bool deleting;
};

struct whisky_seh_unwind_info {
    u8 version_flags;
    u8 prolog_size;
    u8 code_count;
    u8 frame_register_offset;
};

#define WHISKY_SEH_UNW_FLAG_EHANDLER 0x01
#define WHISKY_SEH_UNW_FLAG_UHANDLER 0x02
#define WHISKY_SEH_UNW_FLAG_CHAININFO 0x04
#define WHISKY_SEH_DISPATCH_CONTEXT 0x00000001
#define WHISKY_SEH_DISPOSITION_UNWOUND 4
#define WHISKY_SEH_DISPATCH_UNWOUND 0x80000000U

static void whisky_seh_context_pointer_set(void *context_pointers,
                                           bool floating, u8 index,
                                           u64 address)
{
    struct whisky_seh_nonvolatile_context_pointers *pointers =
        context_pointers;

    if (!pointers || index >= 16)
        return;
    if (floating)
        pointers->floating[index] = (u64 *)(unsigned long)address;
    else
        pointers->integer[index] = (u64 *)(unsigned long)address;
}

struct whisky_seh_decoded_operation {
    u8 code_offset;
    u8 operation;
    u8 info;
    u8 slots;
    u32 extra;
};

struct whisky_seh_dispatcher_context {
    u64 control_pc;
    u64 image_base;
    struct whisky_seh_runtime_function *function_entry;
    u64 establisher_frame;
    u64 target_ip;
    struct whisky_seh_context *context_record;
    void *language_handler;
    void *handler_data;
    struct whisky_seh_unwind_history_table *history_table;
    u32 scope_index;
    u32 fill0;
    /* Private to native dispatch. The guest ABI ends at Fill0. */
    struct whisky_seh_context *exception_context;
};
static_assert(offsetof(struct whisky_seh_dispatcher_context, exception_context) == 0x50);

struct whisky_seh_exception_pointers {
    struct whisky_seh_exception_record *exception_record;
    struct whisky_seh_context *context_record;
};

static int whisky_seh_read(const void *address, void *value, size_t size)
{
    return copy_from_kernel_nofault(value, address, size) ? -EFAULT : 0;
}

static int whisky_seh_read_u16(const void *address, u16 *value)
{
    return whisky_seh_read(address, value, sizeof(*value));
}

static int whisky_seh_read_u32(const void *address, u32 *value)
{
    return whisky_seh_read(address, value, sizeof(*value));
}

static int whisky_seh_read_u64(const void *address, u64 *value)
{
    return whisky_seh_read(address, value, sizeof(*value));
}

static bool whisky_seh_context_size(
    const struct whisky_seh_context *context, size_t *context_size)
{
    struct whisky_seh_context_ex layout;
    s64 all_end;

    if (!context || !context_size)
        return false;
    *context_size = sizeof(*context);
    if (!(READ_ONCE(context->context_flags) & 0x40))
        return true;
    if (whisky_seh_read((const u8 *)context + sizeof(*context), &layout,
                        sizeof(layout)))
        return false;
    all_end = (s64)layout.all.offset + layout.all.length;
    if (layout.all.offset != -(s32)sizeof(*context) ||
        layout.all.length < sizeof(*context) + sizeof(layout) ||
        layout.all.length > sizeof(*context) + 0x80 + 64U * 1024U ||
        layout.legacy.offset != layout.all.offset ||
        layout.legacy.length < sizeof(*context) ||
        layout.xstate.offset < sizeof(layout) ||
        layout.xstate.length < 64 ||
        (s64)layout.xstate.offset + layout.xstate.length > all_end)
        return false;
    *context_size = layout.all.length;
    return true;
}

static LIST_HEAD(whisky_seh_images);
static LIST_HEAD(whisky_seh_tables);
static DEFINE_MUTEX(whisky_seh_lock);

static void whisky_seh_table_release_rcu(struct rcu_head *head)
{
    struct whisky_seh_table *record =
        container_of(head, struct whisky_seh_table, rcu);

    if (record->callback_image)
        whisky_seh_callback_image_release(record->callback_image);
    kfree(record);
}

static void whisky_seh_table_release_callback_image(
    struct whisky_seh_table *record)
{
    void *image = record->callback_image;

    record->callback_image = NULL;
    if (image)
        whisky_seh_callback_image_release(image);
}

static void whisky_seh_image_release_rcu(struct rcu_head *head)
{
    struct whisky_seh_image *image =
        container_of(head, struct whisky_seh_image, rcu);

    kfree(image);
}

static void whisky_seh_table_put(struct whisky_seh_table *record)
{
    if (refcount_dec_and_test(&record->refs)) {
        call_rcu(&record->rcu, whisky_seh_table_release_rcu);
        return;
    }
    wake_up_all(&record->rundown);
}

static gfp_t whisky_seh_allocation_flags(void)
{
    return in_atomic() || irqs_disabled() ? GFP_ATOMIC : GFP_KERNEL;
}

extern struct whisky_seh_runtime_function *
whisky_seh_call_function_table_callback(void *target, u64 control_pc,
                                        void *context);
static bool whisky_seh_unwind_context(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history,
    u32 target_scope_index);

static bool whisky_seh_table_valid(struct whisky_seh_runtime_function *table,
                                   u32 count, u64 image_size,
                                   bool require_sorted)
{
    u32 previous_end = 0;

    if (!table || !count || count > 0x100000)
        return false;
    for (u32 index = 0; index < count; ++index) {
        struct whisky_seh_runtime_function entry;

        if (copy_from_kernel_nofault(&entry, &table[index], sizeof(entry)) ||
            (require_sorted && entry.begin_address < previous_end) ||
            entry.begin_address >= entry.end_address ||
            entry.end_address > image_size || (entry.unwind_info_address & 3) ||
            entry.unwind_info_address > image_size - sizeof(u32))
            return false;
        previous_end = entry.end_address;
    }
    return true;
}

int whisky_seh_image_register(void *mapping, size_t mapped_size,
                              u32 exception_rva, u32 exception_size)
{
    struct whisky_seh_image *image;

    if (!mapping || !mapped_size || !exception_rva || !exception_size ||
        exception_rva > mapped_size || exception_size > mapped_size - exception_rva ||
        exception_size % sizeof(struct whisky_seh_runtime_function))
        return -EINVAL;
    image = kzalloc(sizeof(*image), GFP_KERNEL);
    if (!image)
        return -ENOMEM;
    image->mapping = mapping;
    image->table = (struct whisky_seh_runtime_function *)
        ((u8 *)mapping + exception_rva);
    image->count = exception_size / sizeof(*image->table);
    image->base = (u64)(unsigned long)mapping;
    if (image->base > U64_MAX - mapped_size) {
        kfree(image);
        return -EINVAL;
    }
    image->limit = image->base + mapped_size;
    if (!whisky_seh_table_valid(image->table, image->count, mapped_size,
                                true)) {
        kfree(image);
        return -ENOEXEC;
    }
    mutex_lock(&whisky_seh_lock);
    list_add_tail_rcu(&image->node, &whisky_seh_images);
    mutex_unlock(&whisky_seh_lock);
    return 0;
}

int whisky_seh_image_unregister(void *mapping)
{
    struct whisky_seh_image *image, *next;

    mutex_lock(&whisky_seh_lock);
    list_for_each_entry_safe(image, next, &whisky_seh_images, node) {
        if (image->mapping == mapping) {
            list_del_rcu(&image->node);
            mutex_unlock(&whisky_seh_lock);
            synchronize_rcu();
            kfree(image);
            return 0;
        }
    }
    mutex_unlock(&whisky_seh_lock);
    return -ENOENT;
}

static struct whisky_seh_runtime_function *whisky_seh_find_table(
    struct whisky_seh_runtime_function *table, u32 count, u64 base,
    u64 control_pc)
{
    u32 low = 0;

    while (low < count) {
        u32 middle = low + (count - low) / 2;
        struct whisky_seh_runtime_function entry;

        if (copy_from_kernel_nofault(&entry, &table[middle], sizeof(entry)))
            return NULL;
        if (control_pc < base + entry.begin_address) {
            count = middle;
        } else if (control_pc >= base + entry.end_address) {
            low = middle + 1;
        } else {
            return &table[middle];
        }
    }
    return NULL;
}

static struct whisky_seh_runtime_function *whisky_seh_dynamic_lookup(
    u64 control_pc, u64 *image_base)
{
    struct whisky_seh_table *record;
    struct whisky_seh_runtime_function *result = NULL;
    void *callback = NULL;
    void *callback_context = NULL;
    u64 callback_base = 0;
    u64 matched_base = 0;

    rcu_read_lock();
    list_for_each_entry_rcu(record, &whisky_seh_tables, node) {
        if (control_pc < record->base || control_pc >= record->limit)
            continue;
        if (READ_ONCE(record->deleting) ||
            !refcount_inc_not_zero(&record->refs))
            continue;
        if (READ_ONCE(record->deleting)) {
            whisky_seh_table_put(record);
            continue;
        }
        if (record->callback_table) {
            atomic_inc(&record->active);
            callback = record->callback;
            callback_context = record->context;
            callback_base = record->base;
            break;
        }
        if (record->sorted_table) {
            result = whisky_seh_find_table(record->table, record->count,
                                           record->base, control_pc);
        } else {
            for (u32 index = 0; index < record->count; ++index) {
                struct whisky_seh_runtime_function entry;

                if (copy_from_kernel_nofault(&entry,
                                             &record->table[index],
                                             sizeof(entry)))
                    break;
                if (control_pc >= record->base + entry.begin_address &&
                    control_pc < record->base + entry.end_address) {
                    result = &record->table[index];
                    break;
                }
            }
        }
        if (result)
            matched_base = record->base;
        whisky_seh_table_put(record);
        if (result)
            break;
    }
    rcu_read_unlock();
    if (callback) {
        result = whisky_seh_call_function_table_callback(callback, control_pc,
                                                         callback_context);
        if (result && image_base)
            *image_base = callback_base;
        if (atomic_dec_and_test(&record->active))
            wake_up_all(&record->rundown);
        whisky_seh_table_put(record);
    }
    if (result && !callback && image_base)
        *image_base = matched_base;
    return result;
}

static struct whisky_seh_runtime_function *whisky_seh_history_lookup(
    u64 control_pc, u64 *image_base,
    struct whisky_seh_unwind_history_table *history)
{
    if (!history || !history->search || !history->count ||
        control_pc < history->low_address || control_pc >= history->high_address)
        return NULL;
    for (u32 index = history->local_hint; index < history->count; ++index) {
        struct whisky_seh_runtime_function entry;
        struct whisky_seh_unwind_history_entry *cached = &history->entries[index];

        if (!cached->function_entry ||
            copy_from_kernel_nofault(&entry, cached->function_entry,
                                     sizeof(entry)))
            continue;
        if (control_pc >= cached->image_base + entry.begin_address &&
            control_pc < cached->image_base + entry.end_address) {
            history->local_hint++;
            if (image_base)
                *image_base = cached->image_base;
            return cached->function_entry;
        }
    }
    return NULL;
}

static void whisky_seh_history_store(
    struct whisky_seh_unwind_history_table *history, u64 image_base,
    struct whisky_seh_runtime_function *entry)
{
    struct whisky_seh_runtime_function function;
    u32 slot;
    u64 low_address;
    u64 high_address;

    if (!history || history->search || history->count >=
                                          ARRAY_SIZE(history->entries) ||
        copy_from_kernel_nofault(&function, entry, sizeof(function)))
        return;
    slot = history->count++;
    history->entries[slot].image_base = image_base;
    history->entries[slot].function_entry = entry;
    low_address = image_base + function.begin_address;
    high_address = image_base + function.end_address;
    history->low_address = min(history->low_address, low_address);
    history->high_address = max(history->high_address, high_address);
}

struct whisky_seh_runtime_function *WHISKY_SEH_MS_ABI
whisky_seh_RtlLookupFunctionEntry(u64 control_pc, u64 *image_base,
                                  struct whisky_seh_unwind_history_table *history)
{
    struct whisky_seh_image *image;
    struct whisky_seh_runtime_function *result;

    if (image_base)
        *image_base = 0;
    if (history && history->once)
        history->once = 0;
    result = history && history->search
                 ? whisky_seh_history_lookup(control_pc, image_base, history)
                 : NULL;
    if (result)
        return result;
    result = whisky_seh_dynamic_lookup(control_pc, image_base);
    if (result) {
        if (image_base)
            whisky_seh_history_store(history, *image_base, result);
        return result;
    }

    rcu_read_lock();
    list_for_each_entry_rcu(image, &whisky_seh_images, node) {
        if (control_pc < image->base || control_pc >= image->limit)
            continue;
        if (image_base)
            *image_base = image->base;
        result = whisky_seh_find_table(image->table, image->count,
                                       image->base, control_pc);
        if (result)
            whisky_seh_history_store(history, image->base, result);
        rcu_read_unlock();
        return result;
    }
    rcu_read_unlock();
    return NULL;
}

bool WHISKY_SEH_MS_ABI whisky_seh_RtlAddFunctionTable(
    struct whisky_seh_runtime_function *table, u32 count, u64 base)
{
    struct whisky_seh_table *record;

    if (!table || !count || count > 0x100000 || base > U64_MAX - 0xffffffffULL)
        return false;
    record = kzalloc(sizeof(*record), GFP_KERNEL);
    if (!record)
        return false;
    if (!whisky_seh_table_valid(table, count, 0xffffffffULL, false)) {
        kfree(record);
        return false;
    }
    record->sorted_table = true;
    for (u32 index = 1; index < count; ++index) {
        struct whisky_seh_runtime_function previous;
        struct whisky_seh_runtime_function current_entry;

        if (copy_from_kernel_nofault(&previous, &table[index - 1],
                                     sizeof(previous)) ||
            copy_from_kernel_nofault(&current_entry, &table[index],
                                     sizeof(current_entry))) {
            kfree(record);
            return false;
        }
        if (current_entry.begin_address < previous.begin_address)
            record->sorted_table = false;
    }
    record->table = table;
    record->count = count;
    record->base = base;
    record->limit = base + 0xffffffffULL;
    atomic_set(&record->active, 0);
    refcount_set(&record->refs, 1);
    init_waitqueue_head(&record->rundown);
    mutex_lock(&whisky_seh_lock);
    list_add_tail_rcu(&record->node, &whisky_seh_tables);
    mutex_unlock(&whisky_seh_lock);
    return true;
}

bool WHISKY_SEH_MS_ABI whisky_seh_RtlInstallFunctionTableCallback(
    u64 identifier, u64 base, u32 length, void *callback, void *context,
    const u16 *name)
{
    struct whisky_seh_table *record;

    (void)name;
    if (!callback || (s32)length < 0 || (identifier & 3) != 3 ||
        base > U64_MAX - length)
        return false;
    record = kzalloc(sizeof(*record), GFP_KERNEL);
    if (!record)
        return false;
    record->identifier = identifier;
    record->base = base;
    record->limit = base + length;
    record->length = length;
    record->callback = callback;
    record->context = context;
    if (!whisky_seh_callback_image_claim(callback,
                                        &record->callback_image)) {
        kfree(record);
        return false;
    }
    record->callback_table = true;
    atomic_set(&record->active, 0);
    refcount_set(&record->refs, 1);
    init_waitqueue_head(&record->rundown);
    mutex_lock(&whisky_seh_lock);
    list_add_tail_rcu(&record->node, &whisky_seh_tables);
    mutex_unlock(&whisky_seh_lock);
    return true;
}

bool WHISKY_SEH_MS_ABI whisky_seh_RtlDeleteFunctionTable(
    struct whisky_seh_runtime_function *table)
{
    struct whisky_seh_table *record, *next;

    mutex_lock(&whisky_seh_lock);
    list_for_each_entry_safe(record, next, &whisky_seh_tables, node) {
        if ((record->callback_table &&
             (struct whisky_seh_runtime_function *)(unsigned long)
                 record->identifier == table) ||
            (!record->callback_table && record->table == table)) {
            list_del_rcu(&record->node);
            WRITE_ONCE(record->deleting, true);
            mutex_unlock(&whisky_seh_lock);
            wait_event(record->rundown, refcount_read(&record->refs) == 1);
            whisky_seh_table_release_callback_image(record);
            whisky_seh_table_put(record);
            return true;
        }
    }
    mutex_unlock(&whisky_seh_lock);
    return false;
}

void whisky_seh_cleanup(void)
{
    struct whisky_seh_table *record, *record_next;
    struct whisky_seh_image *image, *image_next;

    mutex_lock(&whisky_seh_lock);
    list_for_each_entry_safe(record, record_next, &whisky_seh_tables, node) {
        list_del_rcu(&record->node);
        WRITE_ONCE(record->deleting, true);
        mutex_unlock(&whisky_seh_lock);
        wait_event(record->rundown, refcount_read(&record->refs) == 1);
        whisky_seh_table_release_callback_image(record);
        whisky_seh_table_put(record);
        mutex_lock(&whisky_seh_lock);
    }
    list_for_each_entry_safe(image, image_next, &whisky_seh_images, node) {
        list_del_rcu(&image->node);
        mutex_unlock(&whisky_seh_lock);
        call_rcu(&image->rcu, whisky_seh_image_release_rcu);
        mutex_lock(&whisky_seh_lock);
    }
    mutex_unlock(&whisky_seh_lock);
    rcu_barrier();
}

/* The assembly transfers through RET on the restored PE stack. Retain the
 * defensive fatal guard for an unexpected return on the C caller's stack. */
extern void WHISKY_SEH_MS_ABI whisky_seh_restore_context_asm(
    struct whisky_seh_context *context, void *xsave_area,
    u64 xstate_mask, void *allocation);
extern s32 whisky_seh_call_scope_filter(
    void *target, struct whisky_seh_exception_pointers *exception_pointers,
    u64 establisher_frame);
extern void whisky_seh_call_scope_termination(
    void *target, u8 abnormal_termination, u64 establisher_frame);

static u64 *whisky_seh_context_register(struct whisky_seh_context *context,
                                        u8 number)
{
    switch (number) {
    case 0: return &context->rax;
    case 1: return &context->rcx;
    case 2: return &context->rdx;
    case 3: return &context->rbx;
    case 4: return &context->rsp;
    case 5: return &context->rbp;
    case 6: return &context->rsi;
    case 7: return &context->rdi;
    case 8: return &context->r8;
    case 9: return &context->r9;
    case 10: return &context->r10;
    case 11: return &context->r11;
    case 12: return &context->r12;
    case 13: return &context->r13;
    case 14: return &context->r14;
    case 15: return &context->r15;
    default: return NULL;
    }
}

static bool whisky_seh_nonvolatile_register(u8 number)
{
    return number == 3 || (number >= 5 && number <= 7) ||
           (number >= 12 && number <= 15);
}

struct whisky_seh_epilogue {
    u64 pops;
    u64 terminator;
    s64 displacement;
    u8 stack_base;
};

static bool whisky_seh_read_instruction(u64 pc, u64 end, void *bytes, size_t size)
{
    return pc < end && size <= end - pc &&
           !whisky_seh_read((const void *)(unsigned long)pc, bytes, size);
}

static bool whisky_seh_primary_function(u64 base,
    struct whisky_seh_runtime_function entry, u32 *primary_begin)
{
    for (unsigned int link = 0; link <= 32; ++link) {
        struct whisky_seh_unwind_info info;
        u64 address;

        if ((entry.unwind_info_address & 3) ||
            check_add_overflow(base, (u64)entry.unwind_info_address, &address) ||
            whisky_seh_read((const void *)(unsigned long)address, &info, sizeof(info)))
            return false;
        if (!(info.version_flags & (WHISKY_SEH_UNW_FLAG_CHAININFO << 3))) {
            *primary_begin = entry.begin_address;
            return true;
        }
        address += sizeof(info) + 2 * ALIGN(info.code_count, 2);
        if (whisky_seh_read((const void *)(unsigned long)address, &entry, sizeof(entry)) ||
            entry.begin_address >= entry.end_address)
            return false;
    }
    return false;
}

/* A branch within a logical function remains part of its body. A jump to
 * its primary entry is a new activation, including a recursive tail call. */
static bool whisky_seh_is_relative_tail(u64 base, u64 destination,
    const struct whisky_seh_runtime_function *entry, bool chained)
{
    struct whisky_seh_runtime_function *target;
    struct whisky_seh_runtime_function target_entry;
    u32 current_primary, target_primary;
    u64 target_base = 0;

    if (destination >= base + entry->begin_address &&
        destination < base + entry->end_address)
        return destination == base + entry->begin_address && !chained;
    target = whisky_seh_RtlLookupFunctionEntry(destination, &target_base, NULL);
    if (!target || target_base != base)
        return true;
    if (whisky_seh_read(target, &target_entry, sizeof(target_entry)) ||
        !whisky_seh_primary_function(base, *entry, &current_primary) ||
        !whisky_seh_primary_function(base, target_entry, &target_primary))
        return false;
    return target_primary != current_primary || destination == base + current_primary;
}

static bool whisky_seh_epilogue_pop(u64 *pc, u64 end, u8 *number)
{
    u8 rex = 0, opcode;
    u64 cursor = *pc;

    if (!whisky_seh_read_instruction(cursor, end, &opcode, 1))
        return false;
    if ((opcode & 0xf0) == 0x40) {
        rex = opcode;
        if (!whisky_seh_read_instruction(++cursor, end, &opcode, 1))
            return false;
    }
    if ((opcode & 0xf8) != 0x58)
        return false;
    *number = (opcode & 7) | ((rex & 1) << 3);
    *pc = cursor + 1;
    return true;
}

static bool whisky_seh_epilogue_terminal(u64 pc, u64 end, u64 base,
    const struct whisky_seh_runtime_function *entry, bool chained)
{
    u8 bytes[7];
    size_t length;
    s32 displacement;
    u8 modrm;

    if (!whisky_seh_read_instruction(pc, end, bytes, 1))
        return false;
    if (bytes[0] == 0xf2 && !whisky_seh_read_instruction(++pc, end, bytes, 1))
        return false;
    switch (bytes[0]) {
    case 0xc3:
        return true;
    case 0xc2:
        return whisky_seh_read_instruction(pc, end, bytes, 3);
    case 0xf3:
        return whisky_seh_read_instruction(pc, end, bytes, 2) && bytes[1] == 0xc3;
    case 0xeb:
    case 0xe9:
        length = bytes[0] == 0xeb ? 2 : 5;
        if (!whisky_seh_read_instruction(pc, end, bytes, length))
            return false;
        if (length == 2)
            displacement = (s8)bytes[1];
        else
            memcpy(&displacement, bytes + 1, sizeof(displacement));
        return whisky_seh_is_relative_tail(base, pc + length + displacement, entry, chained);
    case 0xff:
        return whisky_seh_read_instruction(pc, end, bytes, 6) && bytes[1] == 0x25;
    default:
        if ((bytes[0] & 0xf8) != 0x48 ||
            !whisky_seh_read_instruction(pc, end, bytes, 3) || bytes[1] != 0xff)
            return false;
        modrm = bytes[2];
        if ((modrm & 0x38) != 0x20)
            return false;
        length = 3;
        if (modrm < 0xc0 && (modrm & 7) == 4) {
            if (!whisky_seh_read_instruction(pc, end, bytes, ++length))
                return false;
            if (modrm < 0x40 && (bytes[3] & 7) == 5)
                length += 4;
        } else if (modrm < 0x40 && (modrm & 7) == 5) {
            length += 4;
        }
        if ((modrm & 0xc0) == 0x40)
            ++length;
        else if ((modrm & 0xc0) == 0x80)
            length += 4;
        return length <= end - pc;
    }
}

/* RtlpxVirtualUnwind version-1 scanner, 19041.2965 RVA 0x22862d. */
static bool whisky_seh_find_epilogue(u64 base, u64 pc,
    const struct whisky_seh_runtime_function *entry,
    const struct whisky_seh_unwind_info *info, struct whisky_seh_epilogue *epilogue)
{
    u64 end = base + entry->end_address;
    u8 frame_register = info->frame_register_offset & 0xf;
    u8 bytes[7], number;

    epilogue->stack_base = 4;
    if (whisky_seh_read_instruction(pc, end, bytes, 3)) {
        if (bytes[0] == 0x48 && bytes[1] == 0x83 && bytes[2] == 0xc4 &&
            whisky_seh_read_instruction(pc, end, bytes, 4)) {
            epilogue->displacement = (s8)bytes[3];
            pc += 4;
        } else if (bytes[0] == 0x48 && bytes[1] == 0x81 && bytes[2] == 0xc4 &&
                   whisky_seh_read_instruction(pc, end, bytes, 7)) {
            s32 displacement;

            memcpy(&displacement, bytes + 3, sizeof(displacement));
            epilogue->displacement = displacement;
            pc += 7;
        } else if ((bytes[0] & 0xfe) == 0x48 && bytes[1] == 0x8d && frame_register &&
                   ((bytes[2] & 7) | ((bytes[0] & 1) << 3)) == frame_register &&
                   (bytes[2] & 7) != 4) {
            if ((bytes[2] & 0xf8) == 0x60 &&
                whisky_seh_read_instruction(pc, end, bytes, 4)) {
                epilogue->stack_base = frame_register;
                epilogue->displacement = (s8)bytes[3];
                pc += 4;
            } else if ((bytes[2] & 0xf8) == 0xa0 &&
                       whisky_seh_read_instruction(pc, end, bytes, 7)) {
                s32 displacement;

                memcpy(&displacement, bytes + 3, sizeof(displacement));
                epilogue->stack_base = frame_register;
                epilogue->displacement = displacement;
                pc += 7;
            }
        }
    }
    epilogue->pops = pc;
    while (whisky_seh_epilogue_pop(&pc, end, &number))
        continue;
    epilogue->terminator = pc;
    return whisky_seh_epilogue_terminal(pc, end, base, entry,
        info->version_flags & (WHISKY_SEH_UNW_FLAG_CHAININFO << 3));
}

static int whisky_seh_unwind_return(struct whisky_seh_context *context)
{
    if (whisky_seh_read_u64((void *)(unsigned long)context->rsp, &context->rip))
        return -EFAULT;
    context->rsp += sizeof(u64);
    return 0;
}

static int whisky_seh_unwind_pop(struct whisky_seh_context *context, u8 reg,
                                 void *context_pointers)
{
    u64 address = context->rsp;

    if (whisky_seh_read_u64((void *)(unsigned long)address,
                            whisky_seh_context_register(context, reg)))
        return -EFAULT;
    whisky_seh_context_pointer_set(context_pointers, false, reg, address);
    context->rsp += sizeof(u64);
    return 0;
}

static int whisky_seh_unwind_epilogue(const struct whisky_seh_epilogue *epilogue,
    struct whisky_seh_context *context, void *context_pointers)
{
    u64 pc = epilogue->pops;
    u8 reg;

    context->rsp = *whisky_seh_context_register(context, epilogue->stack_base) +
                   epilogue->displacement;
    while (pc < epilogue->terminator) {
        if (!whisky_seh_epilogue_pop(&pc, epilogue->terminator, &reg) ||
            whisky_seh_unwind_pop(context, reg, context_pointers))
            return -EFAULT;
    }
    /* The virtual unwind returns to the caller even at a tail jump or RET n. */
    return whisky_seh_unwind_return(context);
}

static int whisky_seh_decode_unwind(const void *unwind_address,
                                    struct whisky_seh_unwind_info *info,
                                    struct whisky_seh_decoded_operation *ops,
                                    u32 *operation_count)
{
    static const u8 operation_slots[] = {1, 2, 1, 1, 2, 3, 1, 3, 2, 3, 1};
    unsigned int previous_offset = U8_MAX;
    bool reading_epilogues;
    u32 decoded = 0;

    if (whisky_seh_read(unwind_address, info, sizeof(*info)))
        return -EFAULT;
    if (((info->version_flags & 7) != 1 && (info->version_flags & 7) != 2) ||
        ((info->version_flags >> 3) & ~0x07) ||
        (((info->version_flags >> 3) & WHISKY_SEH_UNW_FLAG_CHAININFO) &&
         ((info->version_flags >> 3) &
          (WHISKY_SEH_UNW_FLAG_EHANDLER | WHISKY_SEH_UNW_FLAG_UHANDLER))) ||
        (!(info->frame_register_offset & 0x0f) && (info->frame_register_offset >> 4)) ||
        ((info->frame_register_offset & 0x0f) &&
         !whisky_seh_nonvolatile_register(info->frame_register_offset & 0x0f)))
        return -ENOEXEC;
    reading_epilogues = (info->version_flags & 7) == 2;
    for (u32 index = 0; index < info->code_count;) {
        struct whisky_seh_decoded_operation *op = &ops[decoded];
        const u8 *slot = (const u8 *)unwind_address + sizeof(*info) + 2 * index;
        u16 code;

        if (whisky_seh_read_u16(slot, &code))
            return -EFAULT;
        op->code_offset = code & 0xff;
        op->operation = (code >> 8) & 0x0f;
        op->info = code >> 12;
        op->extra = 0;
        if (op->operation >= ARRAY_SIZE(operation_slots))
            return -EOPNOTSUPP;
        op->slots = operation_slots[op->operation];
        if (op->operation == WHISKY_SEH_UWOP_EPILOG) {
            if (!reading_epilogues || (!index && (!op->code_offset || op->info > 1)))
                return -ENOEXEC;
        } else {
            reading_epilogues = false;
            if (op->operation == WHISKY_SEH_UWOP_ALLOC_LARGE) {
                if (op->info > 1)
                    return -ENOEXEC;
                op->slots += op->info;
            }
            /* The target's trap stubs use volatile register saves and
             * SET_FPREG records with nonzero OpInfo. The frame register
             * and displacement belong to the header. */
            if (op->code_offset > info->prolog_size || op->code_offset > previous_offset ||
                (op->operation == WHISKY_SEH_UWOP_SET_FPREG &&
                 !(info->frame_register_offset & 0xf)) ||
                (op->operation == WHISKY_SEH_UWOP_PUSH_MACHFRAME && op->info > 1))
                return -ENOEXEC;
            previous_offset = op->code_offset;
        }
        if (index + op->slots > info->code_count)
            return -ENOEXEC;
        if (op->slots == 2) {
            u16 extra;

            if (whisky_seh_read_u16(slot + 2, &extra))
                return -EFAULT;
            op->extra = extra;
        } else if (op->slots == 3 && whisky_seh_read_u32(slot + 2, &op->extra)) {
            return -EFAULT;
        }
        index += op->slots;
        ++decoded;
    }
    *operation_count = decoded;
    return 0;
}

/* The leading v2 record describes the common epilogue length. Subsequent
 * records specify a 12-bit offset back from EndAddress. A zero offset pads
 * the descriptor array. RtlpxVirtualUnwind selects a half-open range. */
static int whisky_seh_v2_epilogue_offset(const struct whisky_seh_runtime_function *entry,
    u32 control_rva, const struct whisky_seh_decoded_operation *ops, u32 count,
    u32 *epilogue_offset)
{
    u32 length, offset;
    bool matched = false;

    if (!count || ops[0].operation != WHISKY_SEH_UWOP_EPILOG)
        return 0;
    length = ops[0].code_offset;
    offset = ops[0].info ? length : 0;
    for (u32 index = 0; index < count && ops[index].operation == WHISKY_SEH_UWOP_EPILOG;
         ++index) {
        if (index) {
            offset = ops[index].code_offset | ((u32)ops[index].info << 8);
            if (!offset)
                break;
        }
        if (!offset)
            continue;
        if (offset > entry->end_address - entry->begin_address || offset < length)
            return -ENOEXEC;
        if (control_rva - (entry->end_address - offset) < length) {
            *epilogue_offset = control_rva - (entry->end_address - offset);
            matched = true;
        }
    }
    return matched;
}

static int whisky_seh_unwind_machine_frame(struct whisky_seh_context *context,
                                           u8 error_code)
{
    u64 address = context->rsp + (error_code ? 8 : 0);

    if (whisky_seh_read_u64((void *)(unsigned long)address, &context->rip) ||
        whisky_seh_read_u64((void *)(unsigned long)(address + 0x18), &context->rsp))
        return -EFAULT;
    return 0;
}

/* RVA 0x330174 uses the remaining pop positions within the metadata
 * scope. The stack deallocation precedes that scope. */
static int whisky_seh_unwind_v2_epilogue(const struct whisky_seh_decoded_operation *ops,
    u32 count, u32 offset, struct whisky_seh_context *context, void *pointers)
{
    u32 position = 0, index = 0;

    while (index < count && ops[index].operation != WHISKY_SEH_UWOP_PUSH_NONVOL &&
           ops[index].operation != WHISKY_SEH_UWOP_PUSH_MACHFRAME)
        ++index;
    while (index < count && ops[index].operation == WHISKY_SEH_UWOP_PUSH_NONVOL) {
        u8 reg = ops[index++].info;
        int result;

        if (position >= offset) {
            result = whisky_seh_unwind_pop(context, reg, pointers);
            if (result)
                return result;
        }
        position += reg < 8 ? 1 : 2;
    }
    if (index < count && ops[index].operation == WHISKY_SEH_UWOP_ALLOC_SMALL &&
        ops[index].info == 0) {
        if (position >= offset)
            context->rsp += 8;
        ++index;
    }
    if (index < count && ops[index].operation == WHISKY_SEH_UWOP_PUSH_MACHFRAME)
        return whisky_seh_unwind_machine_frame(context, 0);
    return whisky_seh_unwind_return(context);
}

struct whisky_seh_unwind_workspace {
    struct whisky_seh_context context;
    struct whisky_seh_nonvolatile_context_pointers pointers;
    struct whisky_seh_decoded_operation operations[U8_MAX];
};

static int whisky_seh_virtual_unwind(u32 handler_type, u64 image_base,
                                     u64 control_pc,
                                     struct whisky_seh_runtime_function *entry_address,
                                     struct whisky_seh_context *context,
                                     void **handler_out, void **handler_data,
                                     u64 *frame,
                                     void *context_pointers,
                                     u32 depth)
{
    struct whisky_seh_unwind_workspace *workspace;
    struct whisky_seh_unwind_info info;
    struct whisky_seh_runtime_function entry;
    struct whisky_seh_context *restored;
    struct whisky_seh_decoded_operation *ops;
    struct whisky_seh_nonvolatile_context_pointers *pointers = NULL;
    u64 establisher_frame, unwind_rva;
    u32 operation_count, offset, epilogue_offset, control_rva;
    bool machine_frame = false;
    const u8 *unwind_address;
    void *handler = NULL, *data = NULL;
    int result;

    if (!context)
        return -EINVAL;
    if (!entry_address) {
        u64 return_slot = context->rsp;

        result = whisky_seh_unwind_return(context);
        if (result)
            return result;
        if (frame)
            *frame = return_slot;
        if (handler_out)
            *handler_out = NULL;
        return 0;
    }
    if (control_pc < image_base || control_pc - image_base > U32_MAX ||
        whisky_seh_read(entry_address, &entry, sizeof(entry)))
        return -EINVAL;
    control_rva = control_pc - image_base;
    if (control_rva < entry.begin_address || control_rva >= entry.end_address)
        return -EINVAL;

    workspace = kmalloc(sizeof(*workspace), whisky_seh_allocation_flags());
    if (!workspace)
        return -ENOMEM;
    restored = &workspace->context;
    *restored = *context;
    ops = workspace->operations;
    establisher_frame = context->rsp;
    if (context_pointers) {
        pointers = &workspace->pointers;
        *pointers = *(struct whisky_seh_nonvolatile_context_pointers *)context_pointers;
    }
    for (u32 link = 0; ; ++link) {
        const u8 *trailer;

        if (link + depth > 32) {
            result = -EOPNOTSUPP;
            goto out;
        }
        if (entry.begin_address >= entry.end_address || (entry.unwind_info_address & 3) ||
            entry.unwind_info_address > U32_MAX - sizeof(info) ||
            check_add_overflow(image_base, (u64)entry.unwind_info_address, &unwind_rva)) {
            result = -ENOEXEC;
            goto out;
        }
        unwind_address = (const u8 *)(unsigned long)unwind_rva;
        result = whisky_seh_decode_unwind(unwind_address, &info, ops, &operation_count);
        if (result)
            goto out;
        offset = control_rva - entry.begin_address;
        if (!link) {
            u8 frame_register = info.frame_register_offset & 0xf;
            bool frame_active = offset >= info.prolog_size ||
                (info.version_flags & (WHISKY_SEH_UNW_FLAG_CHAININFO << 3));
            struct whisky_seh_epilogue epilogue = {};

            if (frame_register && !frame_active)
                for (u32 index = 0; index < operation_count; ++index)
                    if (ops[index].operation == WHISKY_SEH_UWOP_SET_FPREG) {
                        frame_active = ops[index].code_offset <= offset;
                        break;
                    }
            if (frame_register && frame_active)
                establisher_frame = *whisky_seh_context_register(restored, frame_register) -
                                    (info.frame_register_offset & 0xf0);
            if ((info.version_flags & 7) == 1) {
                if (whisky_seh_find_epilogue(image_base, control_pc, &entry, &info, &epilogue)) {
                    result = whisky_seh_unwind_epilogue(&epilogue, restored, pointers);
                    goto out;
                }
            } else {
                result = whisky_seh_v2_epilogue_offset(&entry, control_rva, ops,
                                                        operation_count, &epilogue_offset);
                if (result < 0)
                    goto out;
                if (result > 0) {
                    result = whisky_seh_unwind_v2_epilogue(ops, operation_count,
                                                          epilogue_offset, restored, pointers);
                    goto out;
                }
            }
        }
        for (u32 index = 0; index < operation_count; ++index) {
            const struct whisky_seh_decoded_operation *op = &ops[index];
            u64 slot = establisher_frame;
            u64 *reg;

            if (op->operation == WHISKY_SEH_UWOP_EPILOG ||
                op->operation == WHISKY_SEH_UWOP_SPARE_CODE || op->code_offset > offset)
                continue;
            switch (op->operation) {
            case WHISKY_SEH_UWOP_PUSH_NONVOL:
                result = whisky_seh_unwind_pop(restored, op->info, pointers);
                if (result)
                    goto out;
                break;
            case WHISKY_SEH_UWOP_ALLOC_SMALL:
                restored->rsp += (u64)op->info * 8 + 8;
                break;
            case WHISKY_SEH_UWOP_ALLOC_LARGE:
                restored->rsp += op->info ? (u64)op->extra : (u64)op->extra * 8;
                break;
            case WHISKY_SEH_UWOP_SET_FPREG:
                reg = whisky_seh_context_register(restored, info.frame_register_offset & 0xf);
                restored->rsp = *reg - (info.frame_register_offset & 0xf0);
                break;
            case WHISKY_SEH_UWOP_SAVE_NONVOL:
            case WHISKY_SEH_UWOP_SAVE_NONVOL_FAR:
                reg = whisky_seh_context_register(restored, op->info);
                slot += op->operation == WHISKY_SEH_UWOP_SAVE_NONVOL ?
                        (u64)op->extra * 8 : op->extra;
                if (whisky_seh_read_u64((void *)(unsigned long)slot, reg))
                    goto fault;
                if (op->operation == WHISKY_SEH_UWOP_SAVE_NONVOL)
                    whisky_seh_context_pointer_set(pointers, false, op->info, slot);
                break;
            case WHISKY_SEH_UWOP_SAVE_XMM128:
            case WHISKY_SEH_UWOP_SAVE_XMM128_FAR:
                slot += op->operation == WHISKY_SEH_UWOP_SAVE_XMM128 ?
                        (u64)op->extra * 16 : op->extra;
                if (whisky_seh_read((void *)(unsigned long)slot,
                                    restored->floating_save + 0xa0 + op->info * 16, 16))
                    goto fault;
                whisky_seh_context_pointer_set(pointers, true, op->info, slot);
                break;
            case WHISKY_SEH_UWOP_PUSH_MACHFRAME:
                result = whisky_seh_unwind_machine_frame(restored, op->info);
                if (result)
                    goto out;
                machine_frame = true;
                break;
            default:
                result = -EOPNOTSUPP;
                goto out;
            }
        }
        trailer = unwind_address + sizeof(info) + 2 * ALIGN(info.code_count, 2);
        if (info.version_flags & (WHISKY_SEH_UNW_FLAG_CHAININFO << 3)) {
            if (whisky_seh_read(trailer, &entry, sizeof(entry)))
                goto fault;
            continue;
        }
        if (!machine_frame && whisky_seh_unwind_return(restored))
            goto fault;
        if (offset >= info.prolog_size && ((info.version_flags >> 3) & handler_type)) {
            u32 handler_rva;

            if (whisky_seh_read_u32(trailer, &handler_rva))
                goto fault;
            handler = (void *)(unsigned long)(image_base + handler_rva);
            data = (void *)(trailer + sizeof(handler_rva));
        }
        break;
    }
out:
    if (!result) {
        *context = *restored;
        if (pointers)
            *(struct whisky_seh_nonvolatile_context_pointers *)context_pointers = *pointers;
        if (frame)
            *frame = establisher_frame;
        if (handler_out)
            *handler_out = handler;
        if (handler_data && handler)
            *handler_data = data;
    }
    kfree(workspace);
    return result;
fault:
    result = -EFAULT;
    goto out;
}

__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlRestoreContext(
    struct whisky_seh_context *context,
    struct whisky_seh_exception_record *record)
{
    struct whisky_seh_context_chunk {
        s32 offset;
        u32 length;
    } all, legacy, xstate;
    struct whisky_seh_context_ex {
        struct whisky_seh_context_chunk all;
        struct whisky_seh_context_chunk legacy;
        struct whisky_seh_context_chunk xstate;
    } layout;
    void *allocation = NULL;
    void *xsave_area = NULL;
    u64 xstate_mask = 0;

    if (!context)
        panic("Whisky RtlRestoreContext without context");
    if (record && record->code == 0x80000026) {
        u64 jump_buffer_address = record->information[0];
        u64 jump_values[0x58 / sizeof(u64)];
        u8 xmm_values[10 * 16];

        if (!jump_buffer_address ||
            whisky_seh_read((void *)(unsigned long)(jump_buffer_address + 8),
                            jump_values, sizeof(jump_values)) ||
            whisky_seh_read((void *)(unsigned long)(jump_buffer_address + 0x60),
                            xmm_values, sizeof(xmm_values)))
            panic("Whisky RtlRestoreContext has an invalid longjump buffer");
        context->rbx = jump_values[0];
        context->rsp = jump_values[1];
        context->rbp = jump_values[2];
        context->rsi = jump_values[3];
        context->rdi = jump_values[4];
        context->r12 = jump_values[5];
        context->r13 = jump_values[6];
        context->r14 = jump_values[7];
        context->r15 = jump_values[8];
        context->rip = jump_values[9];
        context->mxcsr = jump_values[10];
        memcpy(context->floating_save + 0xa0 + 6 * 16,
               xmm_values, sizeof(xmm_values));
    } else if (record && record->code == 0x80000029 &&
               record->parameter_count) {
        u64 callback_address = record->information[0];

        if (!callback_address)
            panic("Whisky RtlRestoreContext has invalid consolidate callback");
        context->rip = whisky_seh_call_consolidation(
            (void *)(unsigned long)callback_address, record);
    }
    if (context->context_flags & 0x40) {
        u32 eax = 0x0d;
        u32 ebx;
        u32 ecx = 0;
        u32 edx;
        u32 area_size;
        u32 xcr0_low;
        u32 xcr0_high;
        u64 supported_mask;
        u64 xstate_bv;
        u64 xcomp_bv;
        s64 all_end;
        const u8 *context_ex = (const u8 *)context +
                               sizeof(*context);

        if (!boot_cpu_has(X86_FEATURE_XSAVE) ||
            whisky_seh_read(context_ex, &layout, sizeof(layout)))
            panic("Whisky RtlRestoreContext has an invalid CONTEXT_EX");
        all = layout.all;
        legacy = layout.legacy;
        xstate = layout.xstate;
        all_end = (s64)all.offset + all.length;
        if (all.offset != -(s32)sizeof(*context) ||
            all.length < sizeof(*context) + sizeof(layout) ||
            legacy.offset != all.offset ||
            legacy.length < sizeof(*context) ||
            xstate.offset < sizeof(layout) || xstate.length < 64 ||
            (u64)(u32)xstate.offset + xstate.length > all_end)
            panic("Whisky RtlRestoreContext has malformed CONTEXT_EX chunks");

        asm volatile("xgetbv" : "=a"(xcr0_low), "=d"(xcr0_high)
                     : "c"(0));
        supported_mask = ((u64)xcr0_high << 32) | xcr0_low;
        asm volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
        area_size = ebx;
        if (area_size < 576 || area_size > 64U * 1024U ||
            xstate.length > area_size - 512)
            panic("Whisky RtlRestoreContext XSTATE chunk exceeds CPU area");

        allocation = kmalloc(area_size + 63, GFP_ATOMIC);
        if (!allocation)
            panic("Whisky RtlRestoreContext XSTATE allocation failed");
        xsave_area = PTR_ALIGN(allocation, 64);
        memset(xsave_area, 0, area_size);
        memcpy(xsave_area, context->floating_save,
               sizeof(context->floating_save));
        if (whisky_seh_read(context_ex + xstate.offset,
                            (u8 *)xsave_area + 512, xstate.length)) {
            kfree(allocation);
            panic("Whisky RtlRestoreContext cannot read XSTATE chunk");
        }
        if (whisky_seh_read((u8 *)xsave_area + 512, &xstate_bv,
                            sizeof(xstate_bv)) ||
            whisky_seh_read((u8 *)xsave_area + 520, &xcomp_bv,
                            sizeof(xcomp_bv))) {
            kfree(allocation);
            panic("Whisky RtlRestoreContext has an unreadable XSAVE header");
        }
        if (xcomp_bv & BIT_ULL(63))
            xstate_mask = xcomp_bv & ~BIT_ULL(63);
        else
            xstate_mask = xstate_bv;
        if (!xstate_mask || (xstate_mask & ~supported_mask)) {
            kfree(allocation);
            panic("Whisky RtlRestoreContext requests unsupported XSTATE mask");
        }
    } else {
        memcpy(context->floating_save + 24, &context->mxcsr,
               sizeof(context->mxcsr));
    }
    whisky_nt_seh_retire_imports(context);
    whisky_nt_seh_exception_resume();
    whisky_seh_restore_context_asm(context, xsave_area, xstate_mask,
                                   allocation);
    panic("Whisky RtlRestoreContext returned");
    __builtin_trap();
}

void *whisky_seh_RtlVirtualUnwindImpl(
    u32 handler_type, u64 image_base, u64 control_pc,
    struct whisky_seh_runtime_function *function_entry,
    struct whisky_seh_context *context, void **handler_data,
    u64 *establisher_frame, void *context_pointers, u32 *exception_status)
{
    void *handler = NULL;
    int result;

    if (exception_status)
        *exception_status = 0;
    result = whisky_seh_virtual_unwind(
        handler_type, image_base, control_pc, function_entry, context,
        &handler, handler_data, establisher_frame, context_pointers, 0);
    if (result == -EOPNOTSUPP && exception_status)
        *exception_status = 0xc00000ff;
    else if (result == -EFAULT && exception_status)
        *exception_status = 0xc0000005;
    if (result && handler_data)
        *handler_data = NULL;
    return result ? NULL : handler;
}

bool whisky_seh_step_image_frame(struct whisky_seh_context *context, u64 image_base)
{
    u64 lookup_base;
    struct whisky_seh_runtime_function *entry =
        whisky_seh_RtlLookupFunctionEntry(context->rip, &lookup_base, NULL);

    if (lookup_base && lookup_base != image_base)
        return false;
    return whisky_seh_virtual_unwind(0, image_base, context->rip, entry,
                                     context, NULL, NULL, NULL, NULL, 0) == 0;
}

/* Keep the optional capture off the common dispatch frame. Nested filters
 * retain every enclosing dispatcher frame on the Linux task stack. */
static noinline bool whisky_seh_dispatch_captured_context(
    struct whisky_seh_exception_record *record)
{
    struct whisky_seh_context context;

    whisky_seh_RtlCaptureContext(&context);
    return whisky_seh_RtlDispatchException(record, &context);
}

bool WHISKY_SEH_MS_ABI whisky_seh_RtlDispatchException(
    struct whisky_seh_exception_record *record,
    struct whisky_seh_context *context)
{
    struct whisky_seh_unwind_history_table *history;
    struct whisky_seh_context *walk_context;
    size_t context_size;
    u32 depth = 0;
    bool handled = false;

    if (!record)
        return false;
    if (!context)
        return whisky_seh_dispatch_captured_context(record);
    history = kzalloc(sizeof(*history), whisky_seh_allocation_flags());
    if (!history)
        return false;
    history->low_address = U64_MAX;
    if (!whisky_seh_context_size(context, &context_size)) {
        kfree(history);
        return false;
    }
    walk_context = kmemdup(context, context_size, whisky_seh_allocation_flags());
    if (!walk_context) {
        kfree(history);
        return false;
    }

    /* The language handler receives the faulting context independently of
     * the virtual unwind context carried in the dispatcher record. */
    record->flags &= ~WHISKY_SEH_EXCEPTION_NESTED_CALL;
    while (walk_context->rip && depth++ < 128) {
        u64 control_pc = walk_context->rip;
        u64 base = 0;
        u64 frame = 0;
        void *handler = NULL;
        void *handler_data = NULL;
        struct whisky_seh_runtime_function *entry =
            whisky_seh_RtlLookupFunctionEntry(control_pc, &base, history);
        u32 disposition;

        if (whisky_seh_virtual_unwind(
                WHISKY_SEH_UNW_FLAG_EHANDLER, base, control_pc, entry,
                walk_context, &handler, &handler_data, &frame, NULL, 0))
            break;
        if (!handler)
            continue;
        {
            struct whisky_seh_dispatcher_context dispatcher = {
                .control_pc = control_pc,
                .image_base = base,
                .function_entry = entry,
                .establisher_frame = frame,
                .context_record = walk_context,
                .language_handler = handler,
                .handler_data = handler_data,
                .history_table = history,
                .fill0 = WHISKY_SEH_DISPATCH_CONTEXT,
                .exception_context = context,
            };

            disposition = whisky_seh_call_handler(handler, record, frame,
                                                  context, &dispatcher);
            if (dispatcher.fill0 & WHISKY_SEH_DISPATCH_UNWOUND)
                disposition = WHISKY_SEH_DISPOSITION_UNWOUND;
        }
        if (disposition == 0 &&
            (record->flags & WHISKY_SEH_EXCEPTION_NONCONTINUABLE)) {
            struct whisky_seh_exception_record nested = {
                .code = 0xc0000025,
                .flags = WHISKY_SEH_EXCEPTION_NONCONTINUABLE,
                .nested_record = record,
                .address = (void *)(unsigned long)context->rip,
            };

            kfree(walk_context);
            kfree(history);
            return whisky_seh_RtlDispatchException(&nested, context);
        }
        if (disposition == 1)
            continue;
        if (disposition == 2) {
            record->flags |= WHISKY_SEH_EXCEPTION_NESTED_CALL;
            continue;
        }
        handled = disposition == 0 || disposition == WHISKY_SEH_DISPOSITION_UNWOUND;
        break;
    }
    kfree(walk_context);
    kfree(history);
    return handled;
}

static bool whisky_seh_scope_value(const void *scope_table, u32 index,
                                   u32 field, u32 *value)
{
    u64 offset = sizeof(u32) + (u64)index * 4 * sizeof(u32) +
                 (u64)field * sizeof(u32);

    if (offset > U32_MAX)
        return false;
    return !whisky_seh_read_u32((const u8 *)scope_table + offset, value);
}

u32 WHISKY_SEH_MS_ABI whisky_seh_C_specific_handler(
    struct whisky_seh_exception_record *record, u64 establisher_frame,
    struct whisky_seh_context *context, void *dispatcher_pointer)
{
    struct whisky_seh_dispatcher_context *dispatcher = dispatcher_pointer;
    const u32 exception_unwind_mask =
        WHISKY_SEH_EXCEPTION_UNWINDING |
        WHISKY_SEH_EXCEPTION_EXIT_UNWIND |
        WHISKY_SEH_EXCEPTION_TARGET_UNWIND |
        WHISKY_SEH_EXCEPTION_COLLIDED_UNWIND;
    u32 count;
    u32 scope_index;
    u64 control_offset;

    if (!record || !dispatcher || !dispatcher->handler_data ||
        !dispatcher->image_base || !context)
        return 1;
    if (whisky_seh_read_u32(dispatcher->handler_data, &count))
        return 1;
    scope_index = dispatcher->scope_index;
    control_offset = dispatcher->control_pc - dispatcher->image_base;

    if (!(record->flags & exception_unwind_mask)) {
        for (; scope_index < count; ++scope_index) {
            u32 begin, end, filter_rva, jump_rva;

            if (!whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 0, &begin) ||
                !whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 1, &end) ||
                !whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 2, &filter_rva) ||
                !whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 3, &jump_rva))
                return 1;
            if (control_offset < begin || control_offset >= end ||
                !jump_rva)
                continue;
            if (filter_rva != 1) {
                struct whisky_seh_exception_pointers exception_pointers = {
                    .exception_record = record,
                    .context_record = context,
                };
                s32 filter_result;

                filter_result = whisky_seh_call_scope_filter(
                    (void *)(unsigned long)(dispatcher->image_base +
                                            filter_rva),
                    &exception_pointers, establisher_frame);
                if (filter_result < 0)
                    return 0;
                if (!filter_result)
                    continue;
            }
            if (dispatcher->fill0 & WHISKY_SEH_DISPATCH_CONTEXT) {
                struct whisky_seh_context *unwind_context;
                size_t context_size;
                bool unwound;
                u32 saved_flags = record->flags;

                if (!whisky_seh_context_size(context, &context_size))
                    return 1;
                unwind_context = kmemdup(context, context_size,
                                         whisky_seh_allocation_flags());
                if (!unwind_context)
                    return 1;
                unwound = whisky_seh_unwind_context(
                    establisher_frame, dispatcher->image_base + jump_rva,
                    record, (u64)(s64)(s32)record->code, unwind_context,
                    dispatcher->history_table, dispatcher->scope_index);
                if (unwound)
                    memcpy(context, unwind_context, context_size);
                kfree(unwind_context);
                record->flags = saved_flags;
                return unwound ? WHISKY_SEH_DISPOSITION_UNWOUND : 1;
            }
            whisky_seh_RtlUnwindExFromContext(
                establisher_frame, dispatcher->image_base + jump_rva,
                record, (u64)(s64)(s32)record->code,
                dispatcher->context_record ?: context,
                dispatcher->history_table);
        }
        return 1;
    }

    if (record->flags & WHISKY_SEH_EXCEPTION_UNWINDING) {
        u64 target_offset = dispatcher->target_ip - dispatcher->image_base;

        for (; scope_index < count; ++scope_index) {
            u32 begin, end, handler_rva, jump_rva;

            if (!whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 0, &begin) ||
                !whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 1, &end) ||
                !whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 2, &handler_rva) ||
                !whisky_seh_scope_value(dispatcher->handler_data,
                                        scope_index, 3, &jump_rva))
                return 1;
            if (control_offset < begin || control_offset >= end)
                continue;
            if (record->flags & WHISKY_SEH_EXCEPTION_TARGET_UNWIND) {
                bool target_remains_in_scope = false;

                for (u32 target_scope = 0; target_scope < count;
                     ++target_scope) {
                    u32 target_begin, target_end, target_handler, target_jump;

                    if (!whisky_seh_scope_value(dispatcher->handler_data,
                                                target_scope, 0,
                                                &target_begin) ||
                        !whisky_seh_scope_value(dispatcher->handler_data,
                                                target_scope, 1,
                                                &target_end) ||
                        !whisky_seh_scope_value(dispatcher->handler_data,
                                                target_scope, 2,
                                                &target_handler) ||
                        !whisky_seh_scope_value(dispatcher->handler_data,
                                                target_scope, 3,
                                                &target_jump))
                        return 1;
                    if (target_offset >= target_begin &&
                        target_offset < target_end &&
                        target_handler == handler_rva &&
                        target_jump == jump_rva) {
                        target_remains_in_scope = true;
                        break;
                    }
                }
                if (target_remains_in_scope)
                    return 1;
                if (jump_rva && target_offset == jump_rva)
                    return 1;
            }
            if (!jump_rva && handler_rva) {
                dispatcher->scope_index = scope_index + 1;
                whisky_seh_call_scope_termination(
                    (void *)(unsigned long)(dispatcher->image_base +
                                            handler_rva),
                    1, establisher_frame);
            }
        }
    }
    return 1;
}

static bool whisky_seh_unwind_context(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history,
    u32 target_scope_index)
{
    u32 depth = 0;
    size_t context_size;
    u64 stack_top = (u64)(unsigned long)task_stack_page(current) + THREAD_SIZE;
    unsigned long stack_low, stack_high;

    if (!context || !whisky_seh_context_size(context, &context_size))
        return false;
    if (!target_frame && whisky_nt_get_stack_limits(
            context->rsp, &stack_low, &stack_high))
        stack_top = stack_high;
    if (record)
        record->flags |= WHISKY_SEH_EXCEPTION_UNWINDING;
    while (context->rip && (!target_frame || context->rsp < target_frame) &&
           depth++ < 128) {
        u64 base = 0;
        u64 frame = 0;
        u64 control_pc = context->rip;
        void *handler = NULL;
        void *handler_data = NULL;
        struct whisky_seh_runtime_function *entry;

        if (!target_frame && context->rsp >= stack_top - sizeof(u64)) {
            context->rip = target_ip;
            context->rsp = stack_top - sizeof(u64);
            context->rax = return_value;
            break;
        }
        entry = whisky_seh_RtlLookupFunctionEntry(context->rip, &base,
                                                  history);
        if (record)
            record->flags &= ~WHISKY_SEH_EXCEPTION_TARGET_UNWIND;
        if (whisky_seh_virtual_unwind(WHISKY_SEH_UNW_FLAG_UHANDLER, base,
                                      context->rip, entry, context,
                                      &handler,
                                      &handler_data, &frame, NULL, 0))
            return false;
        if (handler && record) {
            struct whisky_seh_dispatcher_context dispatcher = {
                .control_pc = control_pc,
                .image_base = base,
                .function_entry = entry,
                .establisher_frame = frame,
                .target_ip = target_ip,
                .context_record = context,
                .language_handler = handler,
                .handler_data = handler_data,
                .history_table = history,
            };
            u32 disposition = whisky_seh_call_handler(
                handler, record, frame, context, &dispatcher);

            if (disposition == 3) {
                if (!dispatcher.context_record ||
                    dispatcher.control_pc == control_pc)
                    panic("Whisky invalid collided unwind context");
                if (dispatcher.context_record != context) {
                    size_t collided_context_size;

                    if (!whisky_seh_context_size(dispatcher.context_record,
                                                 &collided_context_size) ||
                        collided_context_size != context_size)
                        panic("Whisky collided context size mismatch");
                    memcpy(context, dispatcher.context_record, context_size);
                }
                context->rip = dispatcher.control_pc;
                record->flags |= WHISKY_SEH_EXCEPTION_COLLIDED_UNWIND;
                continue;
            }
            if (disposition == 2)
                record->flags |= WHISKY_SEH_EXCEPTION_NESTED_CALL;
        }
    }
    if (depth >= 128 || (target_frame &&
                         (!context->rip || context->rsp > target_frame))) {
        return false;
    }
    if (target_frame && context->rsp == target_frame) {
        struct whisky_seh_context *unwind_context;
        struct whisky_seh_runtime_function *entry;
        struct whisky_seh_dispatcher_context dispatcher;
        u64 base = 0;
        u64 establisher_frame = 0;
        void *handler = NULL;
        void *handler_data = NULL;

        entry = whisky_seh_RtlLookupFunctionEntry(context->rip, &base, history);
        unwind_context = kmemdup(context, context_size,
                                 whisky_seh_allocation_flags());
        if (!unwind_context)
            return false;
        if (whisky_seh_virtual_unwind(WHISKY_SEH_UNW_FLAG_UHANDLER, base,
                                      context->rip, entry, unwind_context,
                                      &handler, &handler_data,
                                      &establisher_frame, NULL, 0)) {
            kfree(unwind_context);
            return false;
        }
        if (handler && record && establisher_frame == target_frame) {
            dispatcher = (struct whisky_seh_dispatcher_context) {
                .control_pc = context->rip,
                .image_base = base,
                .function_entry = entry,
                .establisher_frame = establisher_frame,
                .target_ip = target_ip,
                .context_record = context,
                .language_handler = handler,
                .handler_data = handler_data,
                .history_table = history,
                .scope_index = target_scope_index,
            };
            record->flags |= WHISKY_SEH_EXCEPTION_TARGET_UNWIND;
            u32 disposition = whisky_seh_call_handler(
                handler, record, establisher_frame, context, &dispatcher);

            if (disposition == 3) {
                if (!dispatcher.context_record ||
                    dispatcher.control_pc == context->rip) {
                    kfree(unwind_context);
                    panic("Whisky invalid collided target unwind context");
                }
                if (dispatcher.context_record != context) {
                    size_t collided_context_size;

                    if (!whisky_seh_context_size(dispatcher.context_record,
                                                 &collided_context_size) ||
                        collided_context_size != context_size) {
                        kfree(unwind_context);
                        panic("Whisky collided target context size mismatch");
                    }
                    memcpy(context, dispatcher.context_record, context_size);
                }
                context->rip = dispatcher.control_pc;
                record->flags |= WHISKY_SEH_EXCEPTION_COLLIDED_UNWIND;
                kfree(unwind_context);
                return whisky_seh_unwind_context(
                    target_frame, target_ip, record, return_value, context,
                    history, target_scope_index);
            }
            if (disposition == 2)
                record->flags |= WHISKY_SEH_EXCEPTION_NESTED_CALL;
            record->flags &= ~WHISKY_SEH_EXCEPTION_TARGET_UNWIND;
        }
        kfree(unwind_context);
    }
    if (record)
        record->flags &= ~WHISKY_SEH_EXCEPTION_TARGET_UNWIND;
    context->rip = target_ip;
    context->rax = return_value;
    if (target_frame)
        context->rsp = target_frame;
    return true;
}

__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExFromContext(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history)
{
    struct whisky_seh_context local;
    struct whisky_seh_exception_record synthesized_record = {};

    if (!context) {
        whisky_seh_RtlCaptureContext(&local);
        context = &local;
    }
    if (!record) {
        synthesized_record.code = 0xc0000027; /* STATUS_UNWIND */
        synthesized_record.address = (void *)(unsigned long)context->rip;
        record = &synthesized_record;
    }
    if (!target_frame)
        record->flags |= WHISKY_SEH_EXCEPTION_EXIT_UNWIND;
    if (!whisky_seh_unwind_context(target_frame, target_ip, record,
                                   return_value, context, history, 0))
        panic("Whisky RtlUnwindEx could not reach target=%px rip=%px rsp=%px code=%#x flags=%#x",
              (void *)(unsigned long)target_frame,
              (void *)(unsigned long)context->rip,
              (void *)(unsigned long)context->rsp,
              record ? record->code : 0, record ? record->flags : 0);
    whisky_seh_RtlRestoreContext(context, record);
    __builtin_trap();
}

static bool whisky_seh_RtlUnwindExCore(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history)
{
    struct whisky_seh_context local;
    struct whisky_seh_exception_record synthesized_record = {};

    if (!context) {
        whisky_seh_RtlCaptureContext(&local);
        context = &local;
    }
    if (!record) {
        synthesized_record.code = 0xc0000027; /* STATUS_UNWIND */
        synthesized_record.address = (void *)(unsigned long)context->rip;
        record = &synthesized_record;
    }
    if (!target_frame) {
        record->flags |= WHISKY_SEH_EXCEPTION_EXIT_UNWIND;
    }
    if (!whisky_seh_unwind_context(target_frame, target_ip, record,
                                   return_value, context, history, 0))
        return false;
    return true;
}

__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExImpl(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history)
{
    if (!whisky_seh_RtlUnwindExCore(target_frame, target_ip, record,
                                    return_value, context, history))
        panic("Whisky RtlUnwindEx could not reach target=%px context=%px rip=%px rsp=%px code=%#x flags=%#x",
              (void *)(unsigned long)target_frame,
              context,
              (void *)(unsigned long)(context ? context->rip : 0),
              (void *)(unsigned long)(context ? context->rsp : 0),
              record ? record->code : 0, record ? record->flags : 0);
    whisky_seh_RtlRestoreContext(context, record);
    __builtin_trap();
}

__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExCapturedImpl(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history)
{
    whisky_nt_seh_restore_import_caller(context);
    whisky_seh_RtlUnwindExImpl(target_frame, target_ip, record, return_value,
                               context, history);
}

bool WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExCallbackImpl(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history,
    void *dispatcher_context)
{
    struct whisky_seh_dispatcher_context *dispatcher = dispatcher_context;
    struct whisky_seh_context *exception_context = NULL;
    size_t context_size = 0, exception_size;

    if (!dispatcher || !context)
        return false;
    if (dispatcher->fill0 & WHISKY_SEH_DISPATCH_CONTEXT)
        exception_context = dispatcher->exception_context;
    if (exception_context && exception_context != context &&
        (!whisky_seh_context_size(context, &context_size) ||
         !whisky_seh_context_size(exception_context, &exception_size) ||
         context_size != exception_size))
        return false;
    if (!whisky_seh_RtlUnwindExCore(target_frame, target_ip, record,
                                    return_value, context, history))
        return false;
    if (context_size)
        memcpy(exception_context, context, context_size);
    dispatcher->fill0 |= WHISKY_SEH_DISPATCH_UNWOUND;
    return true;
}

bool WHISKY_SEH_MS_ABI whisky_seh_raise_status_context(
    u32 status, struct whisky_seh_context *context)
{
    whisky_nt_seh_restore_import_caller(context);
    whisky_nt_seh_exception_exit();
    struct whisky_seh_exception_record record = {
        .code = status,
        .flags = WHISKY_SEH_EXCEPTION_NONCONTINUABLE,
        .address = context ? (void *)(unsigned long)context->rip : NULL,
    };
    if (!context || !whisky_seh_RtlDispatchException(&record, context))
        panic("Whisky unhandled NT exception %08x at %px rsp=%px",
              status, context ? (void *)(unsigned long)context->rip : NULL,
              context ? (void *)(unsigned long)context->rsp : NULL);
    return true;
}

__noreturn void WHISKY_SEH_MS_ABI whisky_seh_ExRaiseExceptionImpl(
    struct whisky_seh_exception_record *record,
    struct whisky_seh_context *context)
{
    if (!record)
        whisky_seh_ExRaiseStatus(0xc000000dU);
    if (!context)
        panic("Whisky ExRaiseException received no caller context");
    whisky_nt_seh_restore_import_caller(context);
    whisky_nt_seh_exception_exit();
    record->address = (void *)(unsigned long)context->rip;
    if (!whisky_seh_RtlDispatchException(record, context)) {
        pr_info("whisky_ntmm: ExRaiseException search miss code=%#x flags=%#x address=%px rip=%px rsp=%px\n",
                record->code, record->flags, record->address,
                (void *)(unsigned long)context->rip,
                (void *)(unsigned long)context->rsp);
        panic("Whisky unhandled NT exception 0x%08x", record->code);
    }
    whisky_seh_RtlRestoreContext(context, record);
    __builtin_trap();
}

__noreturn void whisky_seh_raise_import_exception(
    struct whisky_seh_exception_record *record)
{
    struct whisky_seh_context *context =
        whisky_nt_seh_import_exception_context();

    if (!context)
        panic("Whisky Executive exception has no import caller");
    whisky_seh_RtlCaptureContext(context);
    whisky_seh_ExRaiseExceptionImpl(record, context);
}
