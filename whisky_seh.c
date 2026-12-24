// SPDX-License-Identifier: GPL-2.0
#include <linux/list.h>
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

struct whisky_seh_epilogue_workspace {
    struct whisky_seh_context restored;
    u64 saved_registers[16];
    bool restored_register[16];
};

static bool whisky_seh_try_epilogue_inner(
    u64 image_base, const struct whisky_seh_runtime_function *entry,
    struct whisky_seh_context *context,
    struct whisky_seh_epilogue_workspace *workspace)
{
    struct whisky_seh_context *restored = &workspace->restored;
    u64 *saved_registers = workspace->saved_registers;
    bool *restored_register = workspace->restored_register;
    u64 pc = context->rip;
    u64 function_end = image_base + entry->end_address;
    unsigned int instruction_count = 0;
    bool changed_stack = false;

    while (instruction_count++ < 16 && pc < function_end) {
        u8 opcode[6];
        u8 first;

        if (whisky_seh_read((void *)(unsigned long)pc, opcode, 1))
            return false;
        first = opcode[0];
        if (first == 0x48) {
            if (whisky_seh_read((void *)(unsigned long)pc, opcode, 3))
                return false;
            if (opcode[1] == 0x83 && opcode[2] == 0xc4) {
                u8 amount;

                if (whisky_seh_read((void *)(unsigned long)(pc + 3),
                                    &amount, sizeof(amount)))
                    return false;
                restored->rsp += (s64)(s8)amount;
                pc += 4;
                changed_stack = true;
                continue;
            }
            if (opcode[1] == 0x81 && opcode[2] == 0xc4) {
                s32 amount;

                if (whisky_seh_read((void *)(unsigned long)(pc + 3),
                                    &amount, sizeof(amount)))
                    return false;
                restored->rsp += (s64)amount;
                pc += 7;
                changed_stack = true;
                continue;
            }
        }

        {
            u8 register_number;
            u64 *register_value;

            if ((first & 0xf8) == 0x58) {
                register_number = first & 7;
                pc += 1;
            } else if (first == 0x41 &&
                       !whisky_seh_read((void *)(unsigned long)(pc + 1),
                                        opcode + 1, 1) &&
                       (opcode[1] & 0xf8) == 0x58) {
                register_number = (opcode[1] & 7) + 8;
                pc += 2;
            } else {
                register_number = 0xff;
            }
            if (register_number != 0xff) {
                if (!whisky_seh_nonvolatile_register(register_number) ||
                    whisky_seh_read_u64(
                        (void *)(unsigned long)restored->rsp,
                        &saved_registers[register_number]))
                    return false;
                register_value = whisky_seh_context_register(
                    restored, register_number);
                if (!register_value)
                    return false;
                restored_register[register_number] = true;
                restored->rsp += sizeof(u64);
                changed_stack = true;
                continue;
            }
        }

        if (first == 0xf3) {
            if (whisky_seh_read((void *)(unsigned long)(pc + 1),
                                opcode + 1, 1))
                return false;
            if (opcode[1] == 0xc3)
                pc += 1;
        }
        if (opcode[0] == 0xc3 || (first == 0xf3 && opcode[1] == 0xc3)) {
            if (!changed_stack ||
                whisky_seh_read_u64((void *)(unsigned long)restored->rsp,
                                    &restored->rip))
                return false;
            restored->rsp += sizeof(u64);
            for (u8 number = 0; number < 16;
                 ++number) {
                u64 *register_value;

                if (!restored_register[number])
                    continue;
                register_value = whisky_seh_context_register(restored, number);
                if (!register_value)
                    return false;
                *register_value = saved_registers[number];
            }
            *context = *restored;
            return true;
        }
        if (first == 0xc2) {
            u16 pop_bytes;

            if (!changed_stack ||
                whisky_seh_read((void *)(unsigned long)(pc + 1),
                                &pop_bytes, sizeof(pop_bytes)) ||
                whisky_seh_read_u64((void *)(unsigned long)restored->rsp,
                                    &restored->rip))
                return false;
            restored->rsp += sizeof(u64) + pop_bytes;
            for (u8 number = 0; number < 16;
                 ++number) {
                u64 *register_value;

                if (!restored_register[number])
                    continue;
                register_value = whisky_seh_context_register(restored, number);
                if (!register_value)
                    return false;
                *register_value = saved_registers[number];
            }
            *context = *restored;
            return true;
        }
        return false;
    }
    return false;
}

static bool whisky_seh_try_epilogue(
    u64 image_base, const struct whisky_seh_runtime_function *entry,
    struct whisky_seh_context *context)
{
    struct whisky_seh_epilogue_workspace *workspace;
    bool result;

    workspace = kzalloc(sizeof(*workspace), whisky_seh_allocation_flags());
    if (!workspace)
        return false;
    workspace->restored = *context;
    result = whisky_seh_try_epilogue_inner(image_base, entry, context,
                                            workspace);
    kfree(workspace);
    return result;
}

static int whisky_seh_decode_unwind(const void *unwind_address,
                                    struct whisky_seh_unwind_info *info,
                                    struct whisky_seh_decoded_operation *ops,
                                    u32 *operation_count)
{
    u8 bytes[4];
    u32 decoded = 0;
    u32 index;

    if (whisky_seh_read(unwind_address, bytes, sizeof(bytes)))
        return -EFAULT;
    info->version_flags = bytes[0];
    info->prolog_size = bytes[1];
    info->code_count = bytes[2];
    info->frame_register_offset = bytes[3];
    if (((info->version_flags & 7) != 1 &&
         (info->version_flags & 7) != 2) ||
        ((info->version_flags >> 3) & ~0x07) || info->code_count > 255 ||
        (((info->version_flags >> 3) & WHISKY_SEH_UNW_FLAG_CHAININFO) &&
         ((info->version_flags >> 3) &
          (WHISKY_SEH_UNW_FLAG_EHANDLER | WHISKY_SEH_UNW_FLAG_UHANDLER))) ||
        (!(info->frame_register_offset & 0x0f) &&
         (info->frame_register_offset >> 4)) ||
         ((info->frame_register_offset & 0x0f) &&
         !whisky_seh_nonvolatile_register(
             info->frame_register_offset & 0x0f))) {
        return -ENOEXEC;
    }
    for (index = 0; index < info->code_count; ++index) {
        u16 code;
        u8 operation;
        u8 slots;

        if (whisky_seh_read_u16((const u8 *)unwind_address + 4 + index * 2,
                                &code))
            return -EFAULT;
        operation = code >> 8 & 0x0f;
        slots = 1;
        if (operation > WHISKY_SEH_UWOP_PUSH_MACHFRAME) {
            return -EOPNOTSUPP;
        }
        if (operation == WHISKY_SEH_UWOP_ALLOC_LARGE)
            slots = (code >> 12) ? 3 : 2;
        else if (operation == WHISKY_SEH_UWOP_SAVE_NONVOL ||
                 operation == WHISKY_SEH_UWOP_SAVE_XMM128)
            slots = 2;
        else if (operation == WHISKY_SEH_UWOP_SAVE_NONVOL_FAR ||
                 operation == WHISKY_SEH_UWOP_SAVE_XMM128_FAR)
            slots = 3;
        if (index + slots > info->code_count ||
            (operation != WHISKY_SEH_UWOP_EPILOG &&
             (code & 0xff) > info->prolog_size) ||
            (operation > WHISKY_SEH_UWOP_PUSH_MACHFRAME &&
             (operation != WHISKY_SEH_UWOP_EPILOG ||
              (info->version_flags & 7) != 2)) ||
            (operation == WHISKY_SEH_UWOP_ALLOC_LARGE &&
             (code >> 12) > 1) ||
            ((operation == WHISKY_SEH_UWOP_PUSH_NONVOL ||
              operation == WHISKY_SEH_UWOP_SAVE_NONVOL ||
              operation == WHISKY_SEH_UWOP_SAVE_NONVOL_FAR) &&
             !whisky_seh_nonvolatile_register(code >> 12)) ||
            (operation == WHISKY_SEH_UWOP_SET_FPREG &&
             (code >> 12) != 0) ||
            (operation == WHISKY_SEH_UWOP_PUSH_MACHFRAME &&
             (code >> 12) > 1) ||
            ((operation == WHISKY_SEH_UWOP_SAVE_XMM128 ||
              operation == WHISKY_SEH_UWOP_SAVE_XMM128_FAR) &&
             ((code >> 12) < 6 || (code >> 12) > 15))) {
            return -ENOEXEC;
        }
        ops[decoded].code_offset = code & 0xff;
        ops[decoded].operation = operation;
        ops[decoded].info = code >> 12;
        ops[decoded].slots = slots;
        ops[decoded].extra = 0;
        if (slots == 2) {
            u16 extra;
            if (whisky_seh_read_u16((const u8 *)unwind_address + 4 +
                                    (index + 1) * 2, &extra))
                return -EFAULT;
            ops[decoded].extra = extra;
        } else if (slots == 3) {
            u32 extra;
            if (whisky_seh_read_u32((const u8 *)unwind_address + 4 +
                                    (index + 1) * 2, &extra))
                return -EFAULT;
            ops[decoded].extra = extra;
        }
        index += slots - 1;
        ++decoded;
    }
    *operation_count = decoded;
    return 0;
}

static int whisky_seh_virtual_unwind(u32 handler_type, u64 image_base,
                                     u64 control_pc,
                                     struct whisky_seh_runtime_function *entry,
                                     struct whisky_seh_context *context,
                                     void **handler_out, void **handler_data,
                                     u64 *frame,
                                     void *context_pointers,
                                     u32 depth)
{
    struct whisky_seh_unwind_info info;
    struct whisky_seh_runtime_function chained_entry;
    struct whisky_seh_decoded_operation *ops;
    u8 *unwind_address;
    u32 operation_count;
    u32 offset;
    u32 index;
    u64 original_rsp;
    void *handler = NULL;
    bool machine_frame;
    int result;

    if (!context)
        return -EINVAL;
    if (!entry) {
        u64 return_slot = context->rsp;

        if (whisky_seh_read_u64((void *)(unsigned long)return_slot,
                                &context->rip))
            return -EFAULT;
        if (context_pointers) {
            memset(context_pointers, 0,
                   sizeof(struct whisky_seh_nonvolatile_context_pointers));
            whisky_seh_context_pointer_set(context_pointers, false, 4,
                                            return_slot);
        }
        if (frame)
            *frame = context->rsp;
        context->rsp += sizeof(u64);
        if (handler_out)
            *handler_out = NULL;
        if (handler_data)
            *handler_data = NULL;
        return 0;
    }
    ops = kcalloc(256, sizeof(*ops), whisky_seh_allocation_flags());
    if (!ops)
        return -ENOMEM;

decode_entry:
    if (depth >= 32) {
        result = -EOPNOTSUPP;
        goto out;
    }
    if (entry->unwind_info_address > 0xffffffffU - 4)
        goto unwind_invalid;
    machine_frame = false;
    unwind_address = (u8 *)(unsigned long)(image_base +
                                           entry->unwind_info_address);
    result = whisky_seh_decode_unwind(unwind_address, &info, ops,
                                      &operation_count);
    if (result)
        goto out;
    original_rsp = context->rsp;
    if (context_pointers)
        memset(context_pointers, 0,
               sizeof(struct whisky_seh_nonvolatile_context_pointers));
    offset = control_pc > image_base + entry->begin_address
                 ? (u32)(control_pc - (image_base + entry->begin_address))
                 : 0;
    if (frame) {
        u8 frame_register = info.frame_register_offset & 0x0f;
        bool frame_register_active = false;

        if (frame_register) {
            for (index = 0; index < operation_count; ++index) {
                if (ops[index].operation == WHISKY_SEH_UWOP_SET_FPREG &&
                    ops[index].code_offset <= offset) {
                    frame_register_active = true;
                    break;
                }
            }
        }
        if (frame_register_active) {
            u64 *frame_register_value = whisky_seh_context_register(
                context, frame_register);

            if (!frame_register_value)
                goto unwind_invalid;
            *frame = *frame_register_value -
                     (u64)(info.frame_register_offset >> 4) * 16;
        } else {
            *frame = original_rsp;
        }
    }
    if (whisky_seh_try_epilogue(image_base, entry, context)) {
        if (handler_out)
            *handler_out = NULL;
        if (handler_data)
            *handler_data = NULL;
        goto out;
    }
    if (context_pointers)
        memset(context_pointers, 0,
               sizeof(struct whisky_seh_nonvolatile_context_pointers));
    for (index = 0; index < operation_count; ++index) {
        struct whisky_seh_decoded_operation *op = &ops[index];
        u64 value;
        u64 *reg;

        if (op->code_offset > offset)
            goto next;
        switch (op->operation) {
        case WHISKY_SEH_UWOP_PUSH_NONVOL:
            {
            u64 save_address = context->rsp;

            if (whisky_seh_read_u64((void *)(unsigned long)save_address,
                                    &value))
                goto unwind_fault;
            reg = whisky_seh_context_register(context, op->info);
            if (!reg)
                goto unwind_invalid;
            whisky_seh_context_pointer_set(context_pointers, false,
                                            op->info, save_address);
            *reg = value;
            context->rsp += 8;
            }
            break;
        case WHISKY_SEH_UWOP_ALLOC_SMALL:
            context->rsp += (u64)op->info * 8 + 8;
            break;
        case WHISKY_SEH_UWOP_ALLOC_LARGE:
            context->rsp += op->info ? (u64)op->extra :
                                       (u64)op->extra * 8;
            break;
        case WHISKY_SEH_UWOP_SET_FPREG:
            reg = whisky_seh_context_register(context,
                                              info.frame_register_offset & 0x0f);
            if (!reg)
                goto unwind_invalid;
            context->rsp = *reg - ((u64)(info.frame_register_offset >> 4) * 16);
            break;
        case WHISKY_SEH_UWOP_SAVE_NONVOL:
        case WHISKY_SEH_UWOP_SAVE_NONVOL_FAR:
            reg = whisky_seh_context_register(context, op->info);
            {
                u64 slot = original_rsp +
                    (op->operation == WHISKY_SEH_UWOP_SAVE_NONVOL
                         ? (u64)op->extra * 8 : op->extra);

                if (!reg || whisky_seh_read_u64(
                                (void *)(unsigned long)slot, &value))
                    goto unwind_fault;
                whisky_seh_context_pointer_set(context_pointers, false,
                                                op->info, slot);
            }
            if (!reg)
                goto unwind_fault;
            *reg = value;
            break;
        case WHISKY_SEH_UWOP_SAVE_XMM128:
        case WHISKY_SEH_UWOP_SAVE_XMM128_FAR: {
            u8 xmm_value[16];
            u64 displacement =
                op->operation == WHISKY_SEH_UWOP_SAVE_XMM128
                    ? (u64)op->extra * 16 : op->extra;
            if (whisky_seh_read((void *)(unsigned long)(original_rsp +
                                    displacement), xmm_value,
                                    sizeof(xmm_value)))
                goto unwind_fault;
            whisky_seh_context_pointer_set(context_pointers, true, op->info,
                                            original_rsp + displacement);
            memcpy(context->floating_save + 0xa0 + op->info * 16,
                   xmm_value, sizeof(xmm_value));
            break;
        }
        case WHISKY_SEH_UWOP_PUSH_MACHFRAME:
            if (whisky_seh_read_u64((void *)(unsigned long)(context->rsp +
                            (op->info ? 0x08 : 0x00)), &context->rip) ||
                whisky_seh_read_u64((void *)(unsigned long)(context->rsp +
                            (op->info ? 0x20 : 0x18)), &context->rsp))
                goto unwind_fault;
            machine_frame = true;
            break;
        default:
            break;
        }
next:
        continue;
    }
    if ((info.version_flags >> 3) & WHISKY_SEH_UNW_FLAG_CHAININFO) {
        u32 aligned_slots = (info.code_count + 1) & ~1U;
        const void *chain_address = unwind_address + 4 + aligned_slots * 2;

        if (whisky_seh_read(chain_address, &chained_entry,
                            sizeof(chained_entry)) ||
            chained_entry.begin_address >= chained_entry.end_address ||
            chained_entry.unwind_info_address > 0xffffffffU - 4) {
            result = -ENOEXEC;
            goto out;
        }
        control_pc = image_base + chained_entry.end_address - 1;
        entry = &chained_entry;
        ++depth;
        goto decode_entry;
    }
    if (!machine_frame) {
        u64 return_slot = context->rsp;

        if (whisky_seh_read_u64((void *)(unsigned long)return_slot,
                                &context->rip))
            goto unwind_fault;
        whisky_seh_context_pointer_set(context_pointers, false, 4,
                                        return_slot);
        context->rsp += sizeof(u64);
    }
    if (((info.version_flags >> 3) &
         (WHISKY_SEH_UNW_FLAG_EHANDLER | WHISKY_SEH_UNW_FLAG_UHANDLER)) &
        handler_type) {
        u32 aligned_slots = (info.code_count + 1) & ~1U;
        u32 handler_rva;
        if (whisky_seh_read_u32(unwind_address + 4 + aligned_slots * 2,
                                &handler_rva))
            goto unwind_fault;
        handler = (void *)(unsigned long)(image_base + handler_rva);
        if (handler_data)
            *handler_data = unwind_address + 4 + aligned_slots * 2 + 4;
    }
    if (handler_out)
        *handler_out = handler;
out:
    kfree(ops);
    return result;
unwind_fault:
    result = -EFAULT;
    goto out;
unwind_invalid:
    result = -EINVAL;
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
    (void)context_pointers;
    if (exception_status)
        *exception_status = 0;
    if (handler_data)
        *handler_data = NULL;
    void *handler = NULL;

    int result = whisky_seh_virtual_unwind(
        handler_type, image_base, control_pc, function_entry, context,
        &handler, handler_data, establisher_frame, context_pointers, 0);
    if (result == -EOPNOTSUPP && exception_status)
        *exception_status = 0xc00000ff;
    else if (result == -EFAULT && exception_status)
        *exception_status = 0xc0000005;
    if (result)
        return NULL;
    return handler;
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
