/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_SEH_H
#define WHISKY_SEH_H

#include <linux/types.h>
#include <linux/stddef.h>

#define WHISKY_SEH_MS_ABI __attribute__((ms_abi))

struct whisky_seh_runtime_function {
    u32 begin_address;
    u32 end_address;
    u32 unwind_info_address;
};

struct whisky_seh_unwind_history_entry {
    u64 image_base;
    struct whisky_seh_runtime_function *function_entry;
};

struct whisky_seh_unwind_history_table {
    u32 count;
    u8 local_hint;
    u8 global_hint;
    u8 search;
    u8 once;
    u64 low_address;
    u64 high_address;
    struct whisky_seh_unwind_history_entry entries[12];
};

struct whisky_seh_context {
    u64 p1_home;
    u64 p2_home;
    u64 p3_home;
    u64 p4_home;
    u64 p5_home;
    u64 p6_home;
    u32 context_flags;
    u32 mxcsr;
    u16 cs;
    u16 ds;
    u16 es;
    u16 fs;
    u16 gs;
    u16 ss;
    u32 eflags;
    u64 dr0;
    u64 dr1;
    u64 dr2;
    u64 dr3;
    u64 dr6;
    u64 dr7;
    u64 rax;
    u64 rcx;
    u64 rdx;
    u64 rbx;
    u64 rsp;
    u64 rbp;
    u64 rsi;
    u64 rdi;
    u64 r8;
    u64 r9;
    u64 r10;
    u64 r11;
    u64 r12;
    u64 r13;
    u64 r14;
    u64 r15;
    u64 rip;
    u8 floating_save[0x200];
    u64 vector_register[26 * 2];
    u64 vector_control;
    u64 debug_control;
    u64 last_branch_to_rip;
    u64 last_branch_from_rip;
    u64 last_exception_to_rip;
    u64 last_exception_from_rip;
} __aligned(16);

extern void whisky_nt_seh_retire_imports(
    const struct whisky_seh_context *context);

struct whisky_seh_context_chunk {
    s32 offset;
    u32 length;
};

struct whisky_seh_context_ex {
    struct whisky_seh_context_chunk all;
    struct whisky_seh_context_chunk legacy;
    struct whisky_seh_context_chunk xstate;
};

static_assert(offsetof(struct whisky_seh_context, rax) == 0x78);
static_assert(offsetof(struct whisky_seh_context, rip) == 0xf8);
static_assert(sizeof(struct whisky_seh_context) == 0x4d0);

struct whisky_seh_nonvolatile_context_pointers {
    u64 *floating[16];
    u64 *integer[16];
};

enum whisky_seh_unwind_operation {
    WHISKY_SEH_UWOP_PUSH_NONVOL = 0,
    WHISKY_SEH_UWOP_ALLOC_LARGE = 1,
    WHISKY_SEH_UWOP_ALLOC_SMALL = 2,
    WHISKY_SEH_UWOP_SET_FPREG = 3,
    WHISKY_SEH_UWOP_SAVE_NONVOL = 4,
    WHISKY_SEH_UWOP_SAVE_NONVOL_FAR = 5,
    WHISKY_SEH_UWOP_EPILOG = 6,
    WHISKY_SEH_UWOP_SPARE_CODE = 7,
    WHISKY_SEH_UWOP_SAVE_XMM128 = 8,
    WHISKY_SEH_UWOP_SAVE_XMM128_FAR = 9,
    WHISKY_SEH_UWOP_PUSH_MACHFRAME = 10,
};

struct whisky_seh_exception_record {
    u32 code;
    u32 flags;
    struct whisky_seh_exception_record *nested_record;
    void *address;
    u32 parameter_count;
    u32 alignment;
    u64 information[15];
};

u32 whisky_seh_call_handler(void *handler,
                            struct whisky_seh_exception_record *record,
                            u64 establisher_frame,
                            struct whisky_seh_context *context,
                            void *dispatcher_context);

#define WHISKY_SEH_EXCEPTION_NONCONTINUABLE 0x00000001U
#define WHISKY_SEH_EXCEPTION_UNWINDING 0x00000002U
#define WHISKY_SEH_EXCEPTION_EXIT_UNWIND 0x00000004U
#define WHISKY_SEH_EXCEPTION_STACK_INVALID 0x00000008U
#define WHISKY_SEH_EXCEPTION_NESTED_CALL 0x00000010U
#define WHISKY_SEH_EXCEPTION_TARGET_UNWIND 0x00000020U
#define WHISKY_SEH_EXCEPTION_COLLIDED_UNWIND 0x00000040U

struct whisky_seh_image;

int whisky_seh_image_register(void *mapping, size_t mapped_size,
                              u32 exception_rva, u32 exception_size);
int whisky_seh_image_unregister(void *mapping);
void whisky_seh_cleanup(void);
bool whisky_seh_callback_image_claim(void *callback, void **image);
void whisky_seh_callback_image_release(void *image);

void WHISKY_SEH_MS_ABI whisky_seh_RtlCaptureContext(
    struct whisky_seh_context *context);
u16 WHISKY_SEH_MS_ABI whisky_seh_RtlCaptureStackBackTrace(
    u32 skip, u32 count, void **frames, u32 *hash);
u16 WHISKY_SEH_MS_ABI whisky_seh_capture_stack_back_trace(
    u32 skip, u32 count, void **frames, u32 *hash, struct whisky_seh_context *context);
bool whisky_seh_step_image_frame(struct whisky_seh_context *context, u64 image_base);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlRestoreContext(
    struct whisky_seh_context *context, struct whisky_seh_exception_record *record);
bool WHISKY_SEH_MS_ABI whisky_seh_RtlDispatchException(
    struct whisky_seh_exception_record *record,
    struct whisky_seh_context *context);
u32 WHISKY_SEH_MS_ABI whisky_seh_C_specific_handler(
    struct whisky_seh_exception_record *record, u64 establisher_frame,
    struct whisky_seh_context *context, void *dispatcher_context);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindEx(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_local_unwind(u64 target_frame,
                                                         u64 target_ip);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExFromContext(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExImpl(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history);
bool WHISKY_SEH_MS_ABI whisky_seh_RtlUnwindExCallbackImpl(
    u64 target_frame, u64 target_ip,
    struct whisky_seh_exception_record *record, u64 return_value,
    struct whisky_seh_context *context,
    struct whisky_seh_unwind_history_table *history,
    void *dispatcher_context);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_ExRaiseStatus(u32 status);
bool WHISKY_SEH_MS_ABI whisky_seh_raise_status_context(
    u32 status, struct whisky_seh_context *context);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_ExRaiseException(
    struct whisky_seh_exception_record *record);
__noreturn void WHISKY_SEH_MS_ABI whisky_seh_ExRaiseExceptionImpl(
    struct whisky_seh_exception_record *record,
    struct whisky_seh_context *context);

struct whisky_seh_runtime_function *WHISKY_SEH_MS_ABI
whisky_seh_RtlLookupFunctionEntry(
    u64 control_pc, u64 *image_base,
    struct whisky_seh_unwind_history_table *history);

bool WHISKY_SEH_MS_ABI whisky_seh_RtlAddFunctionTable(
    struct whisky_seh_runtime_function *table, u32 count, u64 base);
bool WHISKY_SEH_MS_ABI whisky_seh_RtlDeleteFunctionTable(
    struct whisky_seh_runtime_function *table);
bool WHISKY_SEH_MS_ABI whisky_seh_RtlInstallFunctionTableCallback(
    u64 identifier, u64 base, u32 length, void *callback, void *context,
    const u16 *name);

void *WHISKY_SEH_MS_ABI whisky_seh_RtlVirtualUnwind(
    u32 handler_type, u64 image_base, u64 control_pc,
    struct whisky_seh_runtime_function *function_entry,
    struct whisky_seh_context *context, void **handler_data,
    u64 *establisher_frame, void *context_pointers);
void *whisky_seh_RtlVirtualUnwindImpl(
    u32 handler_type, u64 image_base, u64 control_pc,
    struct whisky_seh_runtime_function *function_entry,
    struct whisky_seh_context *context, void **handler_data,
    u64 *establisher_frame, void *context_pointers,
    u32 *exception_status);
void whisky_seh_log_unwind_raise(
    u32 status, struct whisky_seh_context *context);
u64 whisky_seh_call_consolidation(void *target,
                                  struct whisky_seh_exception_record *record);

bool whisky_nt_get_stack_limits(unsigned long stack_pointer,
                                 unsigned long *low_limit,
                                 unsigned long *high_limit);

/* Shared Executive frontends raise from an owned import caller record. */
struct whisky_seh_context *whisky_nt_seh_import_exception_context(void);
__noreturn void whisky_seh_raise_import_exception(
    struct whisky_seh_exception_record *record);

#endif
