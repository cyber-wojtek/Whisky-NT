/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long LONG;
typedef long NTSTATUS;
typedef unsigned long long ULONG64;

struct runtime_function {
    ULONG begin_address;
    ULONG end_address;
    ULONG unwind_info_address;
};

struct unwind_history_entry {
    ULONG64 image_base;
    struct runtime_function *function_entry;
};

struct unwind_history_table {
    ULONG count;
    UCHAR local_hint;
    UCHAR global_hint;
    UCHAR search;
    UCHAR once;
    ULONG64 low_address;
    ULONG64 high_address;
    struct unwind_history_entry entries[12];
};

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    unsigned short *buffer;
};

struct seh_context;
struct exception_record {
    ULONG code;
    ULONG flags;
    void *nested_record;
    void *address;
    ULONG parameter_count;
    ULONG alignment;
    ULONG64 information[15];
};

struct seh_context_pointers {
    ULONG64 *floating[16];
    ULONG64 *integer[16];
};

__declspec(dllimport) struct runtime_function *RtlLookupFunctionEntry(
    ULONG64 control_pc, ULONG64 *image_base, void *history);
__declspec(dllimport) unsigned char RtlAddFunctionTable(
    struct runtime_function *table, ULONG count, ULONG64 base);
__declspec(dllimport) unsigned char RtlDeleteFunctionTable(
    struct runtime_function *table);
__declspec(dllimport) unsigned char RtlInstallFunctionTableCallback(
    ULONG64 identifier, ULONG64 base, ULONG length, void *callback,
    void *context, const unsigned short *name);
__declspec(dllimport) void *RtlVirtualUnwind(
    ULONG handler_type, ULONG64 image_base, ULONG64 control_pc,
    struct runtime_function *entry, void *context, void **handler_data,
    ULONG64 *establisher_frame, void *context_pointers);
__declspec(dllimport) void *ExAllocatePoolWithTag(ULONG pool_type,
                                                ULONG64 size, ULONG tag);
__declspec(dllimport) void ExFreePoolWithTag(void *allocation, ULONG tag);
__declspec(dllimport) unsigned char RtlDispatchException(
    void *record, void *context);
__declspec(dllimport) ULONG __C_specific_handler(
    void *record, ULONG64 establisher_frame, void *context,
    void *dispatcher_context);
__declspec(dllimport) void *KeInitializeEvent(void *event, UCHAR type,
                                               UCHAR initial_state);
__declspec(dllimport) LONG KeSetEvent(void *event, LONG increment, UCHAR wait);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *object, UCHAR reason, UCHAR mode, UCHAR alertable,
    const long long *timeout);
__declspec(dllimport) ULONG KeGetCurrentProcessorNumber(void);
__declspec(dllimport) void RtlCaptureContext(void *context);
__declspec(dllimport) void RtlRestoreContext(void *context, void *record);
__declspec(dllimport) __declspec(noreturn) void RtlUnwindEx(
    ULONG64 target_frame, ULONG64 target_ip, void *record,
    ULONG64 return_value, void *context, void *history);
__declspec(dllimport) void ExRaiseStatus(ULONG status);
extern int seh_restore_context_fixture(void *context, void *observed,
                                       void *restore_routine,
                                       void *observed_context);
extern void seh_raise_fixture(void);
extern unsigned char seh_raise_fixture_end;
extern unsigned char seh_raise_recovery;
extern ULONG seh_hardware_ud2(void);
extern ULONG seh_hardware_int3(void);
extern ULONG seh_hardware_divide(void);
extern ULONG seh_hardware_page_fault(void);
extern ULONG seh_hardware_gpf(void);
extern ULONG seh_hardware_single_step(void);
extern ULONG seh_hardware_overflow_vector(void);
extern ULONG seh_hardware_bounds_vector(void);
extern ULONG seh_hardware_xmm_divide(void);
extern ULONG seh_hardware_x87_divide(void);
extern void seh_hardware_x87_wait(void);
extern unsigned short seh_observed_x87_sw;
extern LONG seh_no_endbr_scope_filter(void);
extern void seh_no_endbr_scope_termination(UCHAR, ULONG64);
extern ULONG seh_no_endbr_filter_calls;
extern ULONG seh_no_endbr_termination_calls;
extern ULONG64 seh_no_endbr_termination_frame;
extern ULONG seh_observed_mxcsr;
extern ULONG seh_hardware_xmm6(void *observed);
extern unsigned char seh_hardware_fixture_end;
extern unsigned char seh_hardware_xmm6_end;
extern ULONG64 seh_capture_rflags(void);
extern unsigned char seh_epilogue_fixture(void);
extern unsigned char seh_epilogue_return;
extern unsigned char seh_epilogue_end;
extern void seh_v2_epilogue_fixture(void);
extern unsigned char seh_v2_epilogue_start;
extern unsigned char seh_v2_epilogue_end;
extern volatile ULONG64 seh_v2_epilogue_rsp;
extern volatile ULONG64 seh_v2_epilogue_return;
extern ULONG seh_extended_restore_fixture(void *context,
                                           void *restore_routine,
                                           ULONG poison_ymm6);
extern volatile unsigned char seh_xstate_observed[32];
extern ULONG seh_longjump_context_fixture(void *context, void *record,
                                           void *restore_routine,
                                           void *observed);
extern ULONG seh_consolidate_context_fixture(void *context, void *record,
                                              void *restore_routine,
                                              void *observed);
extern unsigned char seh_longjump_buffer[0x100];
extern unsigned char seh_longjump_xmm[16];
extern volatile ULONG64 seh_consolidate_entry_rsp;
extern ULONG seh_compiler_scope_run(void);
extern ULONG seh_compiler_scope_filter(void);
extern volatile ULONG64 seh_compiler_scope_expected_rsp;
extern volatile ULONG64 seh_compiler_scope_resume_rsp;
extern ULONG seh_compiler_generated_scope_run(void);
extern ULONG seh_compiler_malformed_unwind_run(
    ULONG64 image_base, ULONG64 control_pc, struct runtime_function *entry);
extern ULONG seh_compiler_exraise_exception_run(void);
extern ULONG seh_gs_context_fixture(void);
extern ULONG seh_gs_vector_prefix_fixture(void);
extern ULONG seh_gs_indexed_fixture(void);
extern ULONG seh_import_abi_fixture(void);
extern ULONG seh_switch_copy_fixture(ULONG selector);
extern ULONG seh_switch_spilled_fixture(ULONG selector);
extern const ULONG seh_switch_divergent_table[4];
extern void seh_switch_divergent_case(void);
extern ULONG seh_gs_leaf_fixture(void);
extern ULONG seh_gs_leaf_dispatch_fixture(void);
extern ULONG seh_gs_relocated_leaf_fixture(void);
extern UCHAR seh_gs_relocated_leaf_fixture_end[];
extern ULONG seh_gs_nmi_window_fixture(void);
typedef ULONG (*seh_gs_leaf_routine)(void);
static seh_gs_leaf_routine volatile seh_gs_relocated_leaf_target =
    seh_gs_relocated_leaf_fixture;
extern ULONG seh_call_unwind_null_record_target(void *context,
                                                 ULONG64 *unused_stack);
extern unsigned char seh_call_unwind_null_start;
extern unsigned char seh_call_unwind_null_end;
extern unsigned char seh_unwind_null_continuation;
extern unsigned char seh_unwind_null_recovery;
extern ULONG64 seh_unwind_null_expected_rsp;
extern volatile ULONG seh_compiler_context_seen;
extern volatile ULONG seh_compiler_finally_calls;
extern ULONG seh_collided_unwind_fixture(
    struct exception_record *record, ULONG64 return_value,
    struct seh_context *context, void *history);
extern unsigned char seh_collided_unwind_leaf;
extern unsigned char seh_collided_unwind_leaf_end;
extern unsigned char seh_collided_outer_resume;
extern volatile ULONG64 seh_collided_outer_rsp;
extern volatile ULONG64 seh_raise_result;
extern volatile ULONG64 seh_raise_expected_rsp;
extern volatile ULONG64 seh_raise_expected_rbp;
extern volatile ULONG64 seh_raise_observed_rsp;
extern volatile ULONG64 seh_raise_observed_rbp;

static volatile ULONG64 force_base_relocation =
    (ULONG64)(void *)&force_base_relocation;
static struct runtime_function dynamic_table[2];
static struct runtime_function callback_runtime_function;
static volatile ULONG callback_rundown_state;
static volatile ULONG callback_rundown_mode;
static __attribute__((aligned(16))) unsigned char callback_entered_event[0x60];
static __attribute__((aligned(16))) unsigned char callback_release_event[0x60];
static unsigned char chained_unwind[0x40];
static const unsigned char dynamic_unwind[] = { 1, 0, 0, 0 };
static unsigned char malformed_unwind[32];
static unsigned char v2_epilogue_unwind[8];
static unsigned char handler_unwind[20];
static unsigned char unwind_null_info[12];
static ULONG unwind_null_handler_calls;
static ULONG unwind_null_handler_valid;
static ULONG64 unwind_null_handler_rsp;
static ULONG seh_scope_table[5];
static ULONG seh_scope_filter_calls;
static LONG seh_scope_filter_disposition;
static struct seh_context *seh_scope_expected_context;
static ULONG seh_scope_termination_calls;
static ULONG64 seh_scope_termination_frame;
static ULONG seh_compiler_scope_filter_calls;
static unsigned char __attribute__((aligned(4))) hardware_unwind[16];
static unsigned char __attribute__((aligned(4))) collided_unwind[0x28];
static ULONG handler_call_count;
static ULONG target_unwind_handler_count;
static ULONG handler_dispositions[2];
static ULONG64 handler_exception_rip[2];
static ULONG64 handler_control_pc[2];
static ULONG64 handler_walk_rip[2];
static ULONG nested_flags_seen;

static volatile ULONG64 observed_restore_rax;

struct seh_context {
    unsigned char reserved[0x30];
    ULONG context_flags;
    ULONG mxcsr;
    USHORT cs;
    USHORT ds;
    USHORT es;
    USHORT fs;
    USHORT gs;
    USHORT ss;
    ULONG eflags;
    unsigned char debug_registers[0x30];
    ULONG64 rax;
    ULONG64 rcx;
    ULONG64 rdx;
    ULONG64 rbx;
    ULONG64 rsp;
    ULONG64 rbp;
    ULONG64 rsi;
    ULONG64 rdi;
    ULONG64 r8;
    ULONG64 r9;
    ULONG64 r10;
    ULONG64 r11;
    ULONG64 r12;
    ULONG64 r13;
    ULONG64 r14;
    ULONG64 r15;
    ULONG64 rip;
    unsigned char floating_save[0x200];
    unsigned char vector_register[26 * 16];
    unsigned char extended_tail[0x30];
};

static long __attribute__((ms_abi)) seh_null_record_target_handler(
    struct exception_record *record, ULONG64 establisher_frame,
    struct seh_context *context, void *dispatcher_context)
{
    (void)establisher_frame;
    (void)dispatcher_context;
    unwind_null_handler_calls++;
    if (record && record->code == 0xc0000027 &&
        (record->flags & 0x22) == 0x22 &&
        record->address == &seh_unwind_null_continuation && context) {
        unwind_null_handler_valid = 1;
        context->rsp = seh_unwind_null_expected_rsp;
        unwind_null_handler_rsp = context->rsp;
    }
    return 1;
}

struct seh_context_chunk {
    LONG offset;
    ULONG length;
};

struct seh_context_ex {
    struct seh_context_chunk all;
    struct seh_context_chunk legacy;
    struct seh_context_chunk xstate;
};

struct seh_extended_context_fixture {
    struct seh_context context;
    struct seh_context_ex layout;
    unsigned char alignment_padding[0x80 - sizeof(struct seh_context_ex)];
    unsigned char xstate_chunk[320];
} __attribute__((aligned(64)));

_Static_assert(sizeof(struct seh_context) == 0x4d0,
               "AMD64 CONTEXT size");
_Static_assert(__builtin_offsetof(struct seh_context, context_flags) == 0x30,
               "AMD64 CONTEXT flags offset");
_Static_assert(__builtin_offsetof(struct seh_extended_context_fixture,
                                  xstate_chunk) == 0x550,
               "CONTEXT_EX XSTATE chunk offset");

struct seh_dispatcher_context {
    ULONG64 control_pc;
    ULONG64 image_base;
    struct runtime_function *function_entry;
    ULONG64 establisher_frame;
    ULONG64 target_ip;
    struct seh_context *context_record;
    void *language_handler;
    void *handler_data;
    void *history_table;
    ULONG scope_index;
    ULONG fill0;
};

struct seh_exception_pointers {
    struct exception_record *exception_record;
    struct seh_context *context_record;
};

static LONG __attribute__((ms_abi)) seh_scope_filter(
    struct seh_exception_pointers *pointers, ULONG64 establisher_frame)
{
    if (!pointers || !pointers->exception_record ||
        pointers->exception_record->code != 0xe7654321 ||
        pointers->context_record != seh_scope_expected_context ||
        establisher_frame != 0x12345678)
        return -1;
    seh_scope_filter_calls++;
    return seh_scope_filter_disposition;
}

static void __attribute__((ms_abi)) seh_scope_termination(
    UCHAR abnormal_termination, ULONG64 establisher_frame)
{
    if (abnormal_termination == 1)
        seh_scope_termination_calls++;
    seh_scope_termination_frame = establisher_frame;
}

LONG __attribute__((ms_abi)) whisky_seh_scope_filter_test(
    struct seh_exception_pointers *pointers, ULONG64 establisher_frame)
{
    if (!pointers || !pointers->exception_record ||
        !pointers->context_record ||
        pointers->exception_record->code != 0xc000001d ||
        pointers->context_record->r10 != 0x13579bdf2468ace0ULL ||
        !establisher_frame)
        return 0;
    seh_compiler_scope_filter_calls++;
    seh_compiler_scope_expected_rsp = pointers->context_record->rsp;
    return 1;
}



struct seh_restore_observed {
    ULONG64 rax;
    ULONG64 eflags;
    unsigned char xmm6[16];
    unsigned char xmm15[16];
    ULONG mxcsr;
    USHORT x87_control_word;
    unsigned char reserved[18];
    ULONG64 r10;
};

_Static_assert(__builtin_offsetof(struct seh_restore_observed, r10) == 0x48,
               "restore fixture R10 offset");

static long __attribute__((ms_abi)) seh_continue_handler(
    void *record, ULONG64 establisher_frame, struct seh_context *context,
    void *dispatcher_context)
{
    ULONG call_index = handler_call_count++;
    struct seh_dispatcher_context *dispatcher = dispatcher_context;

    if (context && dispatcher && dispatcher->context_record && call_index < 2) {
        handler_exception_rip[call_index] = context->rip;
        handler_control_pc[call_index] = dispatcher->control_pc;
        handler_walk_rip[call_index] = dispatcher->context_record->rip;
    }

    if (record && ((struct exception_record *)record)->code != 0xc000009a &&
        ((struct exception_record *)record)->code != 0xc0000005 &&
        ((struct exception_record *)record)->code != 0xc0000025)
        return 2;
    if (record && (((struct exception_record *)record)->flags & 0x10))
        nested_flags_seen++;
    if (record && ((struct exception_record *)record)->code == 0xc0000025 &&
        (((struct exception_record *)record)->flags & 0x2)) {
        if (((struct exception_record *)record)->flags & 0x20)
            target_unwind_handler_count++;
        return 1;
    }
    if (context && record &&
        ((struct exception_record *)record)->code == 0xc000009a)
        context->rax = 0x5ea1ed5500d12345ULL;
    if (context && record && dispatcher_context &&
        ((struct exception_record *)record)->code == 0xc0000025 &&
        !(((struct exception_record *)record)->flags & 0x2)) {
        RtlUnwindEx(establisher_frame,
                    (ULONG64)(void *)&seh_raise_recovery, record,
                    0x5ea1ed5500d12345ULL, context,
                    ((struct seh_dispatcher_context *)dispatcher_context)->history_table);
    }
    (void)dispatcher_context;
    return handler_dispositions[call_index < 2 ? call_index : 1];
}

static ULONG hardware_handler_count;
static ULONG hardware_handler_codes[10];
static ULONG64 hardware_fault_addresses[10];
static ULONG hardware_xmm6_restore_enabled;
static ULONG64 hardware_xmm6_observed[4];
static ULONG hardware_xstate_handler_failures;
static ULONG hardware_xmm_divide_mxcsr;
static ULONG hardware_x87_enabled;
static ULONG hardware_x87_fpu_state;
static ULONG hardware_xstate_bv;
static ULONG hardware_breakpoint_verified;

static long __attribute__((ms_abi)) seh_hardware_continue_handler(
    struct exception_record *record, ULONG64 establisher_frame,
    struct seh_context *context, void *dispatcher_context)
{
    struct seh_context_ex *context_ex = context
        ? (struct seh_context_ex *)((unsigned char *)context +
                                    sizeof(*context))
        : 0;

    (void)establisher_frame;
    (void)dispatcher_context;
    if (!record || !context)
        return 1;
    if (hardware_handler_count < 10) {
        hardware_handler_codes[hardware_handler_count] = record->code;
        if (record->parameter_count > 1)
            hardware_fault_addresses[hardware_handler_count] =
                record->information[1];
    }
    if (record->code == 0xc000001d || record->code == 0xc0000094)
        context->rip += 2;
    else if (record->code == 0xc0000095 || record->code == 0xc000008c) {
        /* INT imm8 saves RIP after the instruction. */
    }
    else if (record->code == 0xc000008e) {
        if (hardware_x87_enabled) {
            unsigned short *floating_state =
                (unsigned short *)(void *)context->floating_save;

            if (context->rip != (ULONG64)(void *)seh_hardware_x87_wait ||
                (floating_state[0] & 4) || !(floating_state[1] & 4))
                hardware_x87_fpu_state |= 1;
            context->rip++;
            floating_state[0] |= 4;
            floating_state[1] &= ~0x3fU;
            hardware_x87_fpu_state |= 2;
        } else {
            context->rip += 4;
            hardware_xmm_divide_mxcsr = context->mxcsr;
            context->mxcsr = (context->mxcsr | 0x200) & ~0x3fU;
        }
    }
    else if (record->code == 0x80000004)
        context->eflags &= ~0x100U;
    else if (record->code == 0x80000003) {
        hardware_breakpoint_verified = context->rip ==
            (ULONG64)(void *)seh_hardware_int3 + 4 &&
            (ULONG64)record->address == context->rip &&
            record->parameter_count == 1 && !record->information[0];
        context->rip++;
    } else {
        if (record->code == 0xc0000005 &&
            record->parameter_count == 2 && record->information[1] == 0 &&
            record->information[0] == 0)
            context->rip += 2;
        else
            return 1;
    }
    if (record->code == 0xc000001d && hardware_xmm6_restore_enabled) {
        ((ULONG64 *)(void *)context->floating_save)[(0xa0 / 8) + 6 * 2] =
            0x0123456789abcdefULL;
        ((ULONG64 *)(void *)context->floating_save)[(0xa0 / 8) + 6 * 2 + 1] =
            0xfedcba9876543210ULL;
        if ((context->context_flags & 0x40) &&
            context_ex->xstate.length >= 64 + 7 * 16) {
            unsigned char *xstate =
                (unsigned char *)context_ex + context_ex->xstate.offset;
            ULONG64 *ymm6_upper = (ULONG64 *)(void *)(xstate + 64 + 6 * 16);
            hardware_xstate_bv = (ULONG)*(ULONG64 *)(void *)xstate;

            if (!(hardware_xstate_bv & 4))
                hardware_xstate_handler_failures |= 1;
            if (ymm6_upper[0] != 0x0102030405060708ULL ||
                ymm6_upper[1] != 0x1112131415161718ULL)
                hardware_xstate_handler_failures |= 2;
            ymm6_upper[0] = 0xa1a2a3a4a5a6a7a8ULL;
            ymm6_upper[1] = 0xb1b2b3b4b5b6b7b8ULL;
        } else {
            hardware_xstate_handler_failures |= 4;
        }
        hardware_xmm6_restore_enabled = 0;
    }
    hardware_handler_count++;
    return 0;
}

static NTSTATUS seh_run_hardware_fixture(void)
{
    ULONG64 image_base = (ULONG64)(void *)hardware_unwind - 0x10000;

    hardware_unwind[0] = 0x09;
    hardware_unwind[1] = 0;
    hardware_unwind[2] = 0;
    hardware_unwind[3] = 0;
    *(ULONG *)(void *)(hardware_unwind + 4) =
        (ULONG)((ULONG64)(void *)seh_hardware_continue_handler - image_base);
    dynamic_table[0].begin_address =
        (ULONG)((ULONG64)(void *)seh_hardware_ud2 - image_base);
    dynamic_table[0].end_address =
        (ULONG)((ULONG64)(void *)&seh_hardware_fixture_end - image_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    hardware_handler_count = 0;
    hardware_breakpoint_verified = 0;
    if (!RtlAddFunctionTable(dynamic_table, 1, image_base))
        return (NTSTATUS)0xc0020030;
    ULONG ud2_result = seh_hardware_ud2();
    ULONG int3_result = seh_hardware_int3();
    ULONG divide_result = seh_hardware_divide();
    ULONG page_fault_result = seh_hardware_page_fault();
    ULONG gpf_result = seh_hardware_gpf();
    ULONG single_step_result = seh_hardware_single_step();
    ULONG overflow_result = seh_hardware_overflow_vector();
    ULONG bounds_result = seh_hardware_bounds_vector();
    ULONG xmm_divide_result = seh_hardware_xmm_divide();
    ULONG x87_divide_result;
    hardware_x87_enabled = 1;
    hardware_x87_fpu_state = 0;
    x87_divide_result = seh_hardware_x87_divide();
    hardware_x87_enabled = 0;
    ULONG failures = 0;

    if (ud2_result != 0x6f31d5a7) failures |= 1U << 0;
    if (int3_result != 0x6f31d5a8) failures |= 1U << 1;
    if (divide_result != 0x6f31d5a9) failures |= 1U << 2;
    if (page_fault_result != 0x6f31d5aa) failures |= 1U << 3;
    if (gpf_result != 0x6f31d5ad) failures |= 1U << 4;
    if (single_step_result != 0x6f31d5ab) failures |= 1U << 5;
    if (overflow_result != 0x6f31d5ae) failures |= 1U << 13;
    if (bounds_result != 0x6f31d5af) failures |= 1U << 14;
    if (xmm_divide_result != 0x6f31d5b0) failures |= 1U << 17;
    if (x87_divide_result != 0x6f31d5b1 || hardware_x87_fpu_state != 2 ||
        !(seh_observed_x87_sw & 4))
        failures |= 1U << 20;
    if (hardware_handler_count != 10) failures |= 1U << 6;
    if (hardware_handler_codes[0] != 0xc000001d) failures |= 1U << 6;
    if (hardware_handler_codes[1] != 0x80000003 || !hardware_breakpoint_verified)
        failures |= 1U << 7;
    if (hardware_handler_codes[2] != 0xc0000094) failures |= 1U << 8;
    if (hardware_handler_codes[3] != 0xc0000005) failures |= 1U << 9;
    if (hardware_handler_codes[4] != 0xc0000005) failures |= 1U << 10;
    if (hardware_handler_codes[5] != 0x80000004) failures |= 1U << 11;
    if (hardware_handler_codes[6] != 0xc0000095) failures |= 1U << 15;
    if (hardware_handler_codes[7] != 0xc000008c) failures |= 1U << 16;
    if (hardware_handler_codes[8] != 0xc000008e) failures |= 1U << 18;
    if (hardware_handler_codes[9] != 0xc000008e) failures |= 1U << 21;
    if ((hardware_xmm_divide_mxcsr & 0x204) != 0x4 ||
        (seh_observed_mxcsr & 0x23f) != 0x200)
        failures |= 1U << 19;
    if (hardware_fault_addresses[3] != 0 ||
        hardware_fault_addresses[4] != 0)
        failures |= 1U << 12;
    if (failures)
        return (NTSTATUS)(0xc0040000 | (failures << 8) |
                          (hardware_handler_count & 0xff));
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020031;
    return 0;
}

static NTSTATUS seh_run_dynamic_hardware_fixture(void)
{
    static const UCHAR code[] = {
        0xf3, 0x0f, 0x1e, 0xfa,             /* ENDBR64 */
        0x0f, 0x0b,                         /* UD2 */
        0x31, 0xd2,                         /* XOR EDX, EDX */
        0x8b, 0x02,                         /* MOV EAX, [RDX] */
        0x65, 0x48, 0x8b, 0x04, 0x25,       /* MOV RAX, GS:[0x18] */
        0x18, 0, 0, 0,
        0xc3,                               /* RET */
    };
    const ULONG tag = 0x65475357;
    const UCHAR *leaf = (const UCHAR *)(void *)seh_gs_relocated_leaf_fixture;
    ULONG64 leaf_size = (ULONG64)seh_gs_relocated_leaf_fixture_end -
                        (ULONG64)leaf;
    ULONG64 blob_size = leaf_size > sizeof(code) ? leaf_size : sizeof(code);
    volatile UCHAR *blob = ExAllocatePoolWithTag(0, blob_size, tag);
    ULONG (*copied_leaf)(void) = (void *)blob;
    ULONG64 (*routine)(void) = (void *)blob;
    ULONG64 address = (ULONG64)(void *)blob;
    ULONG64 handler = (ULONG64)(void *)seh_hardware_continue_handler;
    ULONG64 unwind = (ULONG64)(void *)hardware_unwind;
    ULONG64 base = address < handler ? address : handler;
    ULONG64 kpcr, result;
    ULONG cpuid_leaf = 0;
    ULONG saved_count = hardware_handler_count;
    struct runtime_function function;
    NTSTATUS status = (NTSTATUS)0xc00200c7;

    if (!blob)
        return status;
    for (unsigned int i = 0; i < leaf_size; ++i)
        blob[i] = leaf[i];
    if (copied_leaf() != 0)
        goto free_blob;
    /* A callable allocation does not supply a PE owner for a registered
     * function-table callback. Rejection must leave no registration. */
    if (RtlInstallFunctionTableCallback(0x7003, address, (ULONG)leaf_size,
                                         (void *)blob, 0, 0)) {
        RtlDeleteFunctionTable((struct runtime_function *)0x7003);
        goto free_blob;
    }
    if (RtlDeleteFunctionTable((struct runtime_function *)0x7003))
        goto free_blob;
    if (unwind < base)
        base = unwind;
    if (address - base > 0xffffffffU - sizeof(code) ||
        handler - base > 0xffffffffU || unwind - base > 0xffffffffU)
        goto free_blob;
    for (unsigned int i = 0; i < sizeof(code); ++i)
        blob[i] = code[i];
    __asm__ volatile("cpuid" : "+a"(cpuid_leaf) : : "rbx", "rcx", "rdx", "memory");

    hardware_unwind[0] = 0x09;
    hardware_unwind[1] = 0;
    hardware_unwind[2] = 0;
    hardware_unwind[3] = 0;
    *(ULONG *)(void *)(hardware_unwind + 4) = (ULONG)(handler - base);
    function.begin_address = (ULONG)(address - base);
    function.end_address = (ULONG)(address - base + sizeof(code));
    function.unwind_info_address = (ULONG)(unwind - base);
    if (!RtlAddFunctionTable(&function, 1, base))
        goto free_blob;

    hardware_handler_count = 0;
    __asm__ volatile("movq %%gs:0x18, %0" : "=r"(kpcr));
    result = routine();
    if (RtlDeleteFunctionTable(&function) && result == kpcr && kpcr &&
        hardware_handler_count == 2 &&
        hardware_handler_codes[0] == 0xc000001d &&
        hardware_handler_codes[1] == 0xc0000005 &&
        hardware_fault_addresses[1] == 0)
        status = 0;
    hardware_handler_count = saved_count;
free_blob:
    ExFreePoolWithTag((void *)blob, tag);
    return status;
}

static NTSTATUS seh_run_hardware_xmm6_fixture(void)
{
    ULONG64 image_base = (ULONG64)(void *)hardware_unwind - 0x10000;

    hardware_unwind[0] = 0x09;
    hardware_unwind[1] = 14;
    hardware_unwind[2] = 3;
    hardware_unwind[3] = 0;
    *(USHORT *)(void *)(hardware_unwind + 4) = 0x680e;
    *(USHORT *)(void *)(hardware_unwind + 6) = 2;
    *(USHORT *)(void *)(hardware_unwind + 8) = 0x8208;
    *(USHORT *)(void *)(hardware_unwind + 10) = 0;
    *(ULONG *)(void *)(hardware_unwind + 12) =
        (ULONG)((ULONG64)(void *)seh_hardware_continue_handler - image_base);
    dynamic_table[0].begin_address =
        (ULONG)((ULONG64)(void *)seh_hardware_xmm6 - image_base);
    dynamic_table[0].end_address =
        (ULONG)((ULONG64)(void *)&seh_hardware_xmm6_end - image_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    hardware_xmm6_restore_enabled = 1;
    hardware_xstate_handler_failures = 0;
    hardware_xstate_bv = 0;
    if (!RtlAddFunctionTable(dynamic_table, 1, image_base))
        return (NTSTATUS)0xc0020030;
    ULONG result = seh_hardware_xmm6(hardware_xmm6_observed);
    ULONG failures = 0;

    if (result != 0x6f31d5ac ||
        hardware_xmm6_observed[0] != 0x0123456789abcdefULL ||
        hardware_xmm6_observed[1] != 0xfedcba9876543210ULL ||
        hardware_xmm6_observed[2] != 0xa1a2a3a4a5a6a7a8ULL ||
        hardware_xmm6_observed[3] != 0xb1b2b3b4b5b6b7b8ULL ||
        hardware_xstate_handler_failures)
        failures |= 1U;
    if (hardware_handler_count != 11)
        failures |= 2U;
    if (failures)
        return (NTSTATUS)(0xc0050000 | (failures << 12) |
                          ((hardware_xstate_bv & 0xff) << 4) |
                          (hardware_handler_count & 0xf));
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020031;
    return 0;
}

static ULONG collided_handler_count;

long __attribute__((ms_abi)) seh_collided_unwind_handler(
    struct exception_record *record, ULONG64 establisher_frame,
    struct seh_context *context, struct seh_dispatcher_context *dispatcher)
{
    if (!record || record->code != 0xe1234567 ||
        !(record->flags & 0x2) || !context || !dispatcher ||
        establisher_frame != dispatcher->establisher_frame)
        return 1;
    collided_handler_count++;
    dispatcher->control_pc = (ULONG64)(void *)&seh_collided_unwind_leaf;
    dispatcher->context_record = context;
    return 3;
}

static NTSTATUS seh_run_collided_unwind_fixture(void)
{
    static __attribute__((aligned(16))) struct seh_context context;
    static struct exception_record record;
    ULONG64 dynamic_base = (ULONG64)(void *)collided_unwind - 0x10000;

    collided_unwind[0] = 1; /* Version 1 leaf unwind record. */
    collided_unwind[1] = 0;
    collided_unwind[2] = 0;
    collided_unwind[3] = 0;
    dynamic_table[0].begin_address = (ULONG)(
        (ULONG64)(void *)&seh_collided_unwind_leaf - dynamic_base);
    dynamic_table[0].end_address = (ULONG)(
        (ULONG64)(void *)&seh_collided_unwind_leaf_end - dynamic_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    record.code = 0xe1234567;
    record.flags = 0;
    collided_handler_count = 0;
    seh_collided_outer_rsp = 0;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020032;
    if (seh_collided_unwind_fixture(&record, 0x13579bdf, &context, 0) !=
            0x13579bdf ||
        collided_handler_count != 1 || !(record.flags & 0x40) ||
        context.rip != (ULONG64)(void *)&seh_collided_outer_resume ||
        context.rsp != seh_collided_outer_rsp)
        return (NTSTATUS)0xc0020033;
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020034;
    return 0;
}


static struct runtime_function __attribute__((ms_abi)) *seh_table_callback(
    ULONG64 control_pc, void *context)
{
    (void)context;
    if (__atomic_load_n(&callback_rundown_mode, __ATOMIC_ACQUIRE)) {
        const long long timeout =
            __atomic_load_n(&callback_rundown_mode, __ATOMIC_RELAXED) > 1
                ? -50000000 : -1000000;

        __atomic_store_n(&callback_rundown_state, 1, __ATOMIC_RELEASE);
        KeSetEvent(callback_entered_event, 0, 0);
        KeWaitForSingleObject(callback_release_event, 0, 0, 0, &timeout);
        __atomic_fetch_or(&callback_rundown_state, 4, __ATOMIC_RELEASE);
    }
    return control_pc >= (ULONG64)(void *)&callback_runtime_function &&
           control_pc < (ULONG64)(void *)&callback_runtime_function + 0x10
               ? &callback_runtime_function : 0;
}

static __declspec(noinline) ULONG seh_trigger_software_raise(void)
{
    seh_raise_fixture();
    ULONG result = (ULONG)(seh_raise_result & 0xffffffffU);
    return result;
}

__declspec(noinline) static void zero_exception_record(
    struct exception_record *record)
{
    volatile unsigned char *bytes = (volatile unsigned char *)record;

    for (ULONG index = 0; index < sizeof(*record); ++index)
        bytes[index] = 0;
}

static NTSTATUS seh_run_pool_raise_fixture(void)
{
    ULONG64 image_base = 0;
    ULONG64 dynamic_base = (ULONG64)(void *)handler_unwind - 0x10000;

    handler_unwind[0] = 0x19;
    handler_unwind[1] = 4;
    handler_unwind[2] = 1;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x4204;
    *(ULONG *)(void *)(handler_unwind + 8) =
        (ULONG)((ULONG64)(void *)seh_continue_handler - dynamic_base);
    dynamic_table[0].begin_address =
        (ULONG)((ULONG64)(void *)seh_raise_fixture - dynamic_base);
    dynamic_table[0].end_address =
        (ULONG)((ULONG64)(void *)&seh_raise_fixture_end - dynamic_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    handler_call_count = 0;
    target_unwind_handler_count = 0;
    handler_dispositions[0] = 0;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020018;
    seh_raise_result = 0;
    {
        ULONG returned = seh_trigger_software_raise();
        if (returned != 0x00d12345)
            return (NTSTATUS)(0xc0021900 | (returned & 0xff));
    }
    if (seh_raise_result != 0x5ea1ed5500d12345ULL)
        return (NTSTATUS)0xc002002c;
    if (handler_call_count != 3 || target_unwind_handler_count != 1)
        return (NTSTATUS)(0xc0022d00 | (handler_call_count & 0xff));
    if (seh_raise_observed_rsp != seh_raise_expected_rsp ||
        seh_raise_observed_rbp != seh_raise_expected_rbp)
        return (NTSTATUS)0xc002001b;
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002001a;
    return 0;
}

__declspec(noinline) static ULONG64 seh_frame_fixture(ULONG64 value)
{
    volatile UCHAR stack[256];

    stack[0] = (UCHAR)value;
    stack[255] = (UCHAR)(value >> 8);
    return value + stack[0] + stack[255];
}

static NTSTATUS seh_run_extended_context_fixture(void)
{
    static struct seh_extended_context_fixture extended;
    static const unsigned char expected_low[16] = {
        0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
        0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
    };
    static const unsigned char expected_high[16] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
    };
    static const unsigned char poison_high[16] = {
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
        0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
    };
    ULONG64 *xstate_header;
    volatile unsigned char *clear_bytes = (volatile unsigned char *)&extended;

    for (ULONG index = 0; index < sizeof(extended); ++index)
        clear_bytes[index] = 0;
    *(ULONG *)(void *)((unsigned char *)&extended.context + 0x30) =
        0x0010005f;
    *(ULONG *)(void *)((unsigned char *)&extended.context + 0x34) = 0x1f80;
    *(USHORT *)(void *)extended.context.floating_save = 0x037f;
    *(ULONG *)(void *)(extended.context.floating_save + 0x18) = 0x1f80;
    for (ULONG index = 0; index < sizeof(expected_low); ++index)
        extended.context.floating_save[0xa0 + 6 * 16 + index] =
            expected_low[index];

    extended.layout.all.offset = -(LONG)sizeof(extended.context);
    extended.layout.all.length = sizeof(extended.context) + 0x80 +
                                 sizeof(extended.xstate_chunk);
    extended.layout.legacy.offset = extended.layout.all.offset;
    extended.layout.legacy.length = sizeof(extended.context);
    extended.layout.xstate.offset = 0x80;
    extended.layout.xstate.length = sizeof(extended.xstate_chunk);
    xstate_header = (ULONG64 *)(void *)extended.xstate_chunk;
    xstate_header[0] = 0x7;
    xstate_header[1] = 0;
    for (ULONG index = 0; index < sizeof(expected_high); ++index)
        extended.xstate_chunk[64 + 6 * 16 + index] = expected_high[index];

    if (seh_extended_restore_fixture(&extended.context, RtlRestoreContext,
                                     0) != 0)
        return (NTSTATUS)0xc0020080;
    for (ULONG index = 0; index < sizeof(expected_low); ++index) {
        if (seh_xstate_observed[index] != expected_low[index] ||
            seh_xstate_observed[16 + index] != expected_high[index])
            return (NTSTATUS)(0xc0028100 | index);
    }

    xstate_header[0] = 0x3;
    if (seh_extended_restore_fixture(&extended.context, RtlRestoreContext,
                                     1) != 0)
        return (NTSTATUS)0xc0020081;
    for (ULONG index = 0; index < sizeof(expected_low); ++index) {
        if (seh_xstate_observed[index] != expected_low[index] ||
            seh_xstate_observed[16 + index] != poison_high[index])
            return (NTSTATUS)(0xc0028200 | index);
    }
    return 0;
}

struct seh_longjump_observed {
    ULONG64 rbx;
    ULONG64 rsp;
    ULONG64 rbp;
    ULONG64 rsi;
    ULONG64 rdi;
    ULONG64 r12;
    ULONG64 r14;
    ULONG64 r15;
    ULONG64 r10;
    unsigned char xmm6[16];
};

extern unsigned char seh_consolidate_resume;
static ULONG consolidation_callback_count;
static struct exception_record *consolidation_expected_record;

static ULONG64 __attribute__((ms_abi)) seh_consolidation_callback(
    struct exception_record *record)
{
    if (record != consolidation_expected_record || !record ||
        record->code != 0x80000029 || record->parameter_count != 1)
        consolidation_callback_count |= 0x80000000U;
    consolidation_callback_count++;
    return (ULONG64)(void *)&seh_consolidate_resume;
}

static NTSTATUS seh_run_restore_exception_records(void)
{
    static __attribute__((aligned(16))) struct seh_context context;
    static struct exception_record record;
    struct seh_longjump_observed observed;
    volatile unsigned char *observed_bytes = (volatile unsigned char *)&observed;

    for (ULONG index = 0; index < sizeof(observed); ++index)
        observed_bytes[index] = 0;

    zero_exception_record(&record);
    context.context_flags = 0x0010000f;
    context.eflags = (ULONG)seh_capture_rflags();
    context.r10 = 0x8877665544332211ULL;
    record.code = 0x80000026;
    record.parameter_count = 1;
    record.information[0] = (ULONG64)(void *)seh_longjump_buffer;
    if (seh_longjump_context_fixture(&context, &record, RtlRestoreContext,
                                     &observed) != 0x5a5a5a5a)
        return (NTSTATUS)0xc0020090;
    if (observed.rbx != 0x1122334455667788ULL ||
        observed.rbp != 0x2233445566778899ULL ||
        observed.rsi != 0x33445566778899aaULL ||
        observed.rdi != 0x445566778899aabbULL || observed.r12 != 0 ||
        observed.r14 != 0x66778899aabbccddULL ||
        observed.r15 != 0x778899aabbccddeeULL ||
        observed.r10 != context.r10 ||
        observed.rsp != *(ULONG64 *)(void *)(seh_longjump_buffer + 0x10))
        return (NTSTATUS)0xc0020091;
    if (!((ULONG)seh_capture_rflags() & 0x200))
        return (NTSTATUS)0xc0020094;
    for (ULONG index = 0; index < sizeof(observed.xmm6); ++index)
        if (observed.xmm6[index] != seh_longjump_xmm[index])
            return (NTSTATUS)(0xc0029200 | index);

    zero_exception_record(&record);
    context.context_flags = 0x0010000f;
    context.eflags = (ULONG)seh_capture_rflags();
    context.r10 = 0x13579bdf2468ace0ULL;
    record.code = 0x80000029;
    record.parameter_count = 1;
    record.information[0] = (ULONG64)(void *)seh_consolidation_callback;
    consolidation_callback_count = 0;
    consolidation_expected_record = &record;
    if (seh_consolidate_context_fixture(
            &context, &record, RtlRestoreContext, &observed) != 0)
        return (NTSTATUS)0xc0020092;
    if (consolidation_callback_count != 1 ||
        *(ULONG64 *)(void *)&observed != context.r10 ||
        *(ULONG64 *)(void *)((unsigned char *)&observed + 8) !=
            seh_consolidate_entry_rsp)
        return (NTSTATUS)0xc0020093;
    if (!((ULONG)seh_capture_rflags() & 0x200))
        return (NTSTATUS)0xc0020095;
    return 0;
}

static NTSTATUS seh_run_malformed_unwind_fixture(void)
{
    ULONG64 malformed_base = (ULONG64)(void *)malformed_unwind - 0x100;

    malformed_unwind[0] = 1;
    malformed_unwind[1] = 0;
    malformed_unwind[2] = 1;
    malformed_unwind[3] = 0;
    *(USHORT *)(void *)(malformed_unwind + 4) = 0x0b00;
    dynamic_table[0].begin_address = 0x10;
    dynamic_table[0].end_address = 0x20;
    dynamic_table[0].unwind_info_address = 0x100;
    if (!RtlAddFunctionTable(dynamic_table, 1, malformed_base))
        return (NTSTATUS)0xc0020079;
    if (seh_compiler_malformed_unwind_run(
            malformed_base, malformed_base + 0x14,
            &dynamic_table[0]) != 0x6f31d5ae) {
        RtlDeleteFunctionTable(dynamic_table);
        return (NTSTATUS)0xc0020078;
    }
    malformed_unwind[0] = 0x21;
    malformed_unwind[1] = 0;
    malformed_unwind[2] = 0;
    malformed_unwind[3] = 0;
    *(struct runtime_function *)(void *)(malformed_unwind + 4) =
        (struct runtime_function){ 0x10, 0x20, 0x100 };
    if (seh_compiler_malformed_unwind_run(
            malformed_base, malformed_base + 0x14,
            &dynamic_table[0]) != 0x6f31d5ae) {
        RtlDeleteFunctionTable(dynamic_table);
        return (NTSTATUS)0xc002007b;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002007a;
    return 0;
}

static NTSTATUS seh_run_null_record_target_unwind_fixture(void)
{
    static __attribute__((aligned(16))) struct seh_context context;
    ULONG64 image_base = (ULONG64)(void *)unwind_null_info - 0x10000;
    ULONG64 result;

    unwind_null_info[0] = 0x11; /* Version 1 with UNW_FLAG_UHANDLER. */
    unwind_null_info[1] = 8;
    unwind_null_info[2] = 1;
    unwind_null_info[3] = 0;
    *(USHORT *)(void *)(unwind_null_info + 4) = 0x6208;
    *(ULONG *)(void *)(unwind_null_info + 8) = (ULONG)(
        (ULONG64)(void *)seh_null_record_target_handler - image_base);
    dynamic_table[0].begin_address = (ULONG)(
        (ULONG64)(void *)&seh_call_unwind_null_start - image_base);
    dynamic_table[0].end_address = (ULONG)(
        (ULONG64)(void *)&seh_call_unwind_null_end - image_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    *(ULONG *)(void *)(unwind_null_info + 8) = (ULONG)(
        (ULONG64)(void *)seh_null_record_target_handler - image_base);
    if (!RtlAddFunctionTable(dynamic_table, 1, image_base))
        return (NTSTATUS)0xc002008d;
    RtlCaptureContext(&context);
    unwind_null_handler_calls = 0;
    unwind_null_handler_valid = 0;
    unwind_null_handler_rsp = 0;
    result = seh_call_unwind_null_record_target(&context, 0);
    if (result != 0x6f31d5b4 || context.rax != 0x6f31d5b4 ||
        context.rip != (ULONG64)(void *)&seh_unwind_null_recovery ||
        context.rsp != seh_unwind_null_expected_rsp ||
        unwind_null_handler_calls != 1 || !unwind_null_handler_valid ||
        unwind_null_handler_rsp != seh_unwind_null_expected_rsp) {
        ULONG failures = 0;

        if (result != 0x6f31d5b4) failures |= 1U << 0;
        if (context.rax != 0x6f31d5b4) failures |= 1U << 1;
        if (context.rip != (ULONG64)(void *)&seh_unwind_null_recovery)
            failures |= 1U << 2;
        if (context.rsp != seh_unwind_null_expected_rsp) failures |= 1U << 3;
        if (unwind_null_handler_calls != 1) failures |= 1U << 4;
        if (!unwind_null_handler_valid) failures |= 1U << 5;
        if (unwind_null_handler_rsp != seh_unwind_null_expected_rsp)
            failures |= 1U << 6;
        RtlDeleteFunctionTable(dynamic_table);
        return (NTSTATUS)(0xc0020800 | failures);
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002008f;
    return 0;
}

static NTSTATUS seh_run_epilogue_matrix(void)
{
    static const struct {
        UCHAR bytes[12];
        UCHAR length, frame_register, first_slot, rbx_slot;
    } cases[] = {
        {{0xc3}, 1, 0, 0, 0},
        {{0xc2, 0x20, 0}, 3, 0, 0, 0},
        {{0xf3, 0xc3}, 2, 0, 0, 0},
        {{0xf2, 0xc3}, 2, 0, 0, 0},
        {{0x48, 0x8d, 0x65, 0xe0, 0x5b, 0xc3}, 6, 5, 5, 4},
        {{0x49, 0x8d, 0xa5, 0x20, 0, 0, 0, 0x5b, 0xc3}, 9, 13, 5, 4},
        {{0x48, 0x81, 0xc4, 0x20, 0, 0, 0, 0x5b, 0xc3}, 9, 0, 5, 4},
        {{0x41, 0x5c, 0x5b, 0xc3}, 4, 0, 2, 1},
        {{0xeb, 0x7f}, 2, 0, 0, 0},
        {{0xe9, 0x50, 0, 0, 0}, 5, 0, 0, 0},
        {{0xeb, 0xee}, 2, 0, 0, 0}, /* To the primary entry. */
        {{0xeb, 0xef}, 2, 0, 4, 0}, /* Into the current body. */
        {{0xff, 0x25, 0, 0, 0, 0}, 6, 0, 0, 0},
        {{0xf2, 0xff, 0x25, 0, 0, 0, 0}, 7, 0, 0, 0},
        {{0x48, 0xff, 0x20}, 3, 0, 0, 0},
        {{0x49, 0xff, 0xe0}, 3, 0, 0, 0},
        {{0x48, 0xff, 0x24, 0x25, 0, 0, 0, 0}, 8, 0, 0, 0},
        {{0x48, 0xff, 0x60, 0x20}, 4, 0, 0, 0},
        {{0x48, 0xff, 0xa0, 0x20, 0, 0, 0}, 7, 0, 0, 0},
        {{0xff, 0xe0}, 2, 0, 4, 0}, /* No REX.W and not RIP-relative. */
        {{0xe9, 0, 0}, 3, 0, 4, 0}, /* Truncated relative branch. */
        {{0x48, 0x83, 0xc4, 8, 0x48, 0x83, 0xc4, 8, 0xc3}, 9, 0, 4, 0},
        {{0x48, 0x8d, 0x63, 0, 0xc3}, 5, 5, 4, 0}, /* Wrong frame register. */
    };
    static __declspec(align(16)) UCHAR image[0x180];
    static __declspec(align(16)) struct seh_context context;
    struct seh_context_pointers pointers;
    ULONG64 stack[12], frame;
    ULONG64 base = (ULONG64)(void *)image;

    for (ULONG index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        struct runtime_function entry = {0, 0x10 + cases[index].length, 0x100};
        ULONG slot = cases[index].first_slot;
        void *handler_data = (void *)1;
        volatile UCHAR *pointer_bytes = (volatile UCHAR *)&pointers;

        for (ULONG j = 0; j < sizeof(pointers); ++j)
            pointer_bytes[j] = 0;
        for (ULONG j = 0; j < 12; ++j)
            stack[j] = 0x9876000000000000ULL + j;
        for (ULONG j = 0; j < cases[index].length; ++j)
            image[0x10 + j] = cases[index].bytes[j];
        image[0] = 0x90;
        image[0x100] = 1;
        image[0x101] = 4;
        image[0x102] = 1;
        image[0x103] = cases[index].frame_register;
        *(USHORT *)(void *)(image + 0x104) = 0x3204;
        context.rip = base; /* The epilogue scanner must use ControlPc. */
        context.rsp = (ULONG64)(void *)stack;
        context.rbp = (ULONG64)(void *)&stack[8];
        context.r13 = (ULONG64)(void *)stack;
        context.rbx = 0;
        context.r12 = 0;
        pointers.integer[4] = &stack[11];
        if (RtlVirtualUnwind(0, base, base + 0x10, &entry, &context,
                             &handler_data, &frame, &pointers) || handler_data != (void *)1 ||
            context.rip != stack[slot] || context.rsp != (ULONG64)(void *)&stack[slot + 1] ||
            pointers.integer[4] != &stack[11])
            return (NTSTATUS)(0xc0028500U | index);
        if (cases[index].rbx_slot &&
            (context.rbx != stack[cases[index].rbx_slot] ||
             pointers.integer[3] != &stack[cases[index].rbx_slot]))
            return (NTSTATUS)(0xc0028600U | index);
        if (index == 7 && (context.r12 != stack[0] || pointers.integer[12] != stack))
            return (NTSTATUS)0xc0028607U;
    }
    {
        struct runtime_function entry = {0, 0x100, 0x100};
        void *handler_data = (void *)1;

        image[0x100] = 2;
        image[0x101] = 4;
        image[0x102] = 3;
        image[0x103] = 0;
        *(USHORT *)(void *)(image + 0x104) = 0x1603; /* Scope at end, 3 bytes. */
        *(USHORT *)(void *)(image + 0x106) = 0x0600;
        *(USHORT *)(void *)(image + 0x108) = 0xc004; /* PUSH R12. */
        for (ULONG offset = 0; offset <= 2; offset += 2) {
            context.rip = base + 0xfd + offset;
            context.rsp = (ULONG64)(void *)&stack[0];
            context.r12 = 0;
            if (RtlVirtualUnwind(0, base, context.rip, &entry, &context,
                                 &handler_data, &frame, 0) || handler_data != (void *)1 ||
                context.rip != stack[!offset] ||
                context.rsp != (ULONG64)(void *)&stack[1 + !offset] ||
                context.r12 != (offset ? 0 : stack[0]))
                return (NTSTATUS)(0xc0028700U | offset);
        }
    }
    return 0;
}

static NTSTATUS seh_run_unwind_metadata_matrix(void)
{
    static __declspec(align(16)) UCHAR image[0x400];
    static __declspec(align(16)) struct seh_context context;
    struct seh_context_pointers pointers;
    volatile UCHAR *pointer_bytes = (volatile UCHAR *)&pointers;
    struct runtime_function primary = {0, 0x40, 0x140};
    struct runtime_function chained = {0x50, 0x80, 0x100};
    ULONG64 stack[16], frame;
    ULONG64 base = (ULONG64)(void *)image;
    void *handler_data;

    for (ULONG index = 0; index < sizeof(pointers); ++index)
        pointer_bytes[index] = 0;
    for (ULONG index = 0; index < 16; ++index)
        stack[index] = 0xa987000000000000ULL + index;
    image[4] = image[0x20] = image[0x58] = 0x90;
    /* The primary saves RSI against its established frame. The chained
     * fragment adds an RBX save without establishing another frame. */
    *(ULONG *)(void *)(image + 0x140) = 0x25050c09;
    *(USHORT *)(void *)(image + 0x144) = 0x640c;
    *(USHORT *)(void *)(image + 0x146) = 3;
    *(USHORT *)(void *)(image + 0x148) = 0x0308;
    *(USHORT *)(void *)(image + 0x14a) = 0x3204;
    *(USHORT *)(void *)(image + 0x14c) = 0x5001;
    *(ULONG *)(void *)(image + 0x150) = 0x190;
    *(ULONG *)(void *)(image + 0x100) = 0x25020221;
    *(USHORT *)(void *)(image + 0x104) = 0x3402;
    *(USHORT *)(void *)(image + 0x106) = 2;
    *(struct runtime_function *)(void *)(image + 0x108) = primary;

    context.rip = base + 4;
    context.rsp = (ULONG64)(void *)stack;
    context.rbp = (ULONG64)(void *)&stack[4];
    context.rsi = 0;
    handler_data = (void *)1;
    if (RtlVirtualUnwind(1, base, context.rip, &primary, &context,
                         &handler_data, &frame, &pointers) || handler_data != (void *)1 ||
        context.rsi || context.rip != stack[5] || context.rbp != stack[4] ||
        frame != (ULONG64)(void *)stack || pointers.integer[6])
        return (NTSTATUS)0xc0028801U;

    context.rip = base + 0x58;
    context.rsp = (ULONG64)(void *)&stack[12];
    context.rbp = (ULONG64)(void *)&stack[4];
    context.rbx = context.rsi = 0;
    handler_data = 0;
    if (RtlVirtualUnwind(1, base, context.rip, &chained, &context,
                         &handler_data, &frame, &pointers) != image + 0x190 ||
        handler_data != image + 0x154 || frame != (ULONG64)(void *)stack ||
        context.rip != stack[5] || context.rsp != (ULONG64)(void *)&stack[6] ||
        context.rbx != stack[2] || context.rsi != stack[3] ||
        pointers.integer[3] != &stack[2] || pointers.integer[6] != &stack[3] ||
        pointers.integer[5] != &stack[4])
        return (NTSTATUS)0xc0028802U;

    /* Malformed chained metadata must not publish any partial register or
     * pointer updates from the valid fragment. */
    image[0x140] = 3;
    context.rip = base + 0x58;
    context.rsp = (ULONG64)(void *)&stack[12];
    context.rbp = (ULONG64)(void *)&stack[4];
    context.rbx = 0;
    pointers.integer[3] = &stack[15];
    frame = 1;
    if (RtlVirtualUnwind(1, base, context.rip, &chained, &context,
                         &handler_data, &frame, &pointers) || handler_data ||
        context.rip != base + 0x58 || context.rsp != (ULONG64)(void *)&stack[12] ||
        context.rbx || pointers.integer[3] != &stack[15] || frame != 1)
        return (NTSTATUS)0xc0028803U;

    for (ULONG error_code = 0; error_code <= 1; ++error_code) {
        *(ULONG *)(void *)(image + 0x140) = 0x00010001;
        *(USHORT *)(void *)(image + 0x144) = 0x0a00 | (error_code << 12);
        context.rip = base + 0x20;
        context.rsp = (ULONG64)(void *)stack;
        if (RtlVirtualUnwind(0, base, context.rip, &primary, &context,
                             &handler_data, &frame, 0) ||
            context.rip != stack[error_code] || context.rsp != stack[error_code + 3])
            return (NTSTATUS)(0xc0028810U | error_code);
    }
    {
        struct runtime_function traps = {0, 0x40, 0x180};
        static const USHORT codes[] = {
            0x040e, 6,           /* SAVE RAX at +0x30. */
            0x250d, 0x38, 0,    /* SAVE FAR RDX at +0x38. */
            0x080c, 4,           /* SAVE XMM0 at +0x40. */
            0x590b, 0x50, 0,    /* SAVE FAR XMM5 at +0x50. */
            0x5308,             /* SET_FPREG with OpInfo 5. */
            0x0704, 0xffff, 0,  /* Ignored three-slot spare code. */
            0x1002,             /* PUSH RCX. */
        };
        ULONG64 *xmm0 = (void *)(context.floating_save + 0xa0);
        ULONG64 *xmm5 = xmm0 + 10;

        *(ULONG *)(void *)(image + 0x180) = 0x550f0e01;
        for (ULONG index = 0; index < sizeof(codes) / sizeof(codes[0]); ++index)
            *(USHORT *)(void *)(image + 0x184 + index * 2) = codes[index];
        context.rip = base + 0x20;
        context.rsp = (ULONG64)(void *)&stack[15];
        context.rbp = (ULONG64)(void *)&stack[10];
        context.rax = context.rcx = context.rdx = 0;
        pointers.integer[2] = &stack[14];
        handler_data = (void *)1;
        if (RtlVirtualUnwind(0, base, context.rip, &traps, &context,
                             &handler_data, &frame, &pointers) ||
            handler_data != (void *)1 || frame != (ULONG64)(void *)stack ||
            context.rax != stack[6] || context.rdx != stack[7] ||
            context.rcx != stack[0] || context.rip != stack[1] ||
            context.rsp != (ULONG64)(void *)&stack[2] ||
            xmm0[0] != stack[8] || xmm0[1] != stack[9] ||
            xmm5[0] != stack[10] || xmm5[1] != stack[11] ||
            pointers.integer[0] != &stack[6] || pointers.integer[1] != &stack[0] ||
            pointers.integer[2] != &stack[14] ||
            pointers.floating[0] != &stack[8] || pointers.floating[5] != &stack[10])
            return (NTSTATUS)0xc0028812U;
    }
    {
        struct runtime_function v2 = {0, 0x300, 0x380};
        static const struct {
            ULONG pc;
            ULONG restored_register;
            ULONG return_slot;
        } cases[] = {
            {0x101, 0, 1}, /* Earlier POP. */
            {0x102, 16, 0}, /* Earlier terminator. */
            {0x103, 3, 4}, /* First byte after the scope. */
            {0x2ef, 3, 4}, /* Last byte before the later scope. */
            {0x2f0, 0, 1}, /* Later POP. */
            {0x2f1, 16, 0}, /* Later terminator. */
            {0x2f2, 3, 4}, /* First byte after the later scope. */
        };

        *(ULONG *)(void *)(image + 0x380) = 0x00060402;
        *(USHORT *)(void *)(image + 0x384) = 0x0602; /* Shared length. */
        *(USHORT *)(void *)(image + 0x386) = 0x0610; /* Last scope. */
        *(USHORT *)(void *)(image + 0x388) = 0x16ff; /* Earlier scope. */
        *(USHORT *)(void *)(image + 0x38a) = 0x0600; /* Descriptor padding. */
        *(USHORT *)(void *)(image + 0x38c) = 0x2204; /* ALLOC_SMALL 24. */
        *(USHORT *)(void *)(image + 0x38e) = 0x3001;
        for (ULONG index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
            ULONG reg_slot = cases[index].restored_register;
            ULONG return_slot = cases[index].return_slot;

            context.rip = base + cases[index].pc;
            context.rsp = (ULONG64)(void *)stack;
            context.rbx = 0;
            pointers.integer[3] = &stack[15];
            if (RtlVirtualUnwind(0, base, context.rip, &v2, &context,
                                 &handler_data, &frame, &pointers) ||
                context.rip != stack[return_slot] ||
                context.rbx != (reg_slot < 16 ? stack[reg_slot] : 0) ||
                context.rsp != (ULONG64)(void *)&stack[return_slot + 1] ||
                pointers.integer[3] != &stack[reg_slot < 16 ? reg_slot : 15])
                return (NTSTATUS)(0xc0028820U | index);
        }
    }
    return 0;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    ULONG64 image_base = 0;
    struct runtime_function *entry;
    ULONG64 dynamic_base;
    ULONG64 stack_return;
    ULONG64 frame;
    void *handler_data;
    struct exception_record record;
    zero_exception_record(&record);
    record.code = 0xc0000005;
    static struct seh_context context;

    (void)driver_object;
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'E') {
        NTSTATUS status = seh_run_epilogue_matrix();

        return status ? status : seh_run_unwind_metadata_matrix();
    }
    static unsigned short raise_registry_marker[] = { 'R' };
    static unsigned short restore_records_marker[] = { 'J' };
    static unsigned short callback_install_marker[] = { 'I' };
    static unsigned short callback_delete_marker[] = { 'D' };
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer &&
        (registry_path->buffer[0] == 'G' ||
         registry_path->buffer[0] == 'H')) {
        static __declspec(align(16)) unsigned char migration_event[0x100];
        const long long timeout = -50000000;
        ULONG initial_expected = registry_path->buffer[0] == 'H' ? 1 : 0;
        ULONG resumed_expected = initial_expected + 1;
        ULONG initial_processor;
        ULONG resumed_processor;
        ULONG initial_gs_status;
        ULONG resumed_gs_status;
        ULONG initial_raw_processor;
        ULONG resumed_raw_processor;
        const volatile UCHAR *initial_kpcr;
        const volatile UCHAR *resumed_kpcr;
        const volatile UCHAR *initial_prcb;
        const ULONG code_tag = 0x7357744e;
        static const UCHAR read_cpu[] = {
            0xf3, 0x0f, 0x1e, 0xfa,             /* ENDBR64 */
            0x65, 0x8b, 0x04, 0x25,             /* MOV EAX, GS:[disp32] */
            0xa4, 0x01, 0, 0,
            0xc3,                               /* RET */
        };
        volatile UCHAR *code = ExAllocatePoolWithTag(0, sizeof(read_cpu),
                                                     code_tag);
        ULONG (*read_raw_processor)(void) = (void *)code;
        NTSTATUS wait_status;

        if (!code)
            return (NTSTATUS)0xc00200b6;
        for (unsigned int index = 0; index < sizeof(read_cpu); ++index)
            code[index] = read_cpu[index];
        KeInitializeEvent(migration_event, 0, 0);
        initial_gs_status = seh_gs_context_fixture();
        initial_processor = KeGetCurrentProcessorNumber();
        initial_raw_processor = read_raw_processor();
        __asm__ volatile("movq %%gs:0x18, %0\n\t"
                         "movq %%gs:0x20, %1"
                         : "=r"(initial_kpcr), "=r"(initial_prcb));
        wait_status = KeWaitForSingleObject(migration_event, 0, 0, 0,
                                             &timeout);
        resumed_processor = KeGetCurrentProcessorNumber();
        resumed_gs_status = seh_gs_context_fixture();
        resumed_raw_processor = read_raw_processor();
        __asm__ volatile("movq %%gs:0x18, %0" : "=r"(resumed_kpcr));
        ExFreePoolWithTag((void *)code, code_tag);
        return wait_status == 0x102 &&
                       initial_processor == initial_expected &&
                       resumed_processor == resumed_expected &&
                       initial_raw_processor == initial_expected &&
                       resumed_raw_processor == resumed_expected &&
                       initial_kpcr != resumed_kpcr &&
                       *(const volatile ULONG *)(initial_prcb + 0x24) ==
                           initial_expected &&
                       *(const volatile void *const volatile *)(initial_kpcr + 0x18) ==
                           initial_kpcr &&
                       *(const volatile void *const volatile *)(initial_kpcr + 0x20) ==
                           initial_prcb &&
                       !initial_gs_status && !resumed_gs_status
                   ? 0 : (NTSTATUS)0xc00200b0;
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'T')
        return seh_gs_context_fixture() == 0
                   ? 0 : (NTSTATUS)0xc00200b5;
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'N')
        return seh_gs_nmi_window_fixture() == 0
                   ? 0 : (NTSTATUS)0xc00200c3;
    if (!seh_gs_vector_prefix_fixture())
        return (NTSTATUS)0xc00200ae;
    if (!seh_gs_indexed_fixture())
        return (NTSTATUS)0xc00200af;
    if (seh_gs_relocated_leaf_target != seh_gs_relocated_leaf_fixture)
        return (NTSTATUS)0xc00200c4;
    if (seh_gs_leaf_fixture() != 0)
        return (NTSTATUS)0xc00200c0;
    if (seh_gs_relocated_leaf_target != seh_gs_relocated_leaf_fixture)
        return (NTSTATUS)0xc00200c5;
    if (seh_gs_leaf_dispatch_fixture() != 0)
        return (NTSTATUS)0xc00200c1;
    if (seh_gs_relocated_leaf_target != seh_gs_relocated_leaf_fixture)
        return (NTSTATUS)0xc00200c6;
    if (seh_gs_relocated_leaf_target() != 0)
        return (NTSTATUS)0xc00200c2;
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'C') {
        ULONG64 callback_base = (ULONG64)(void *)&callback_runtime_function;
        ULONG64 image_base = 0;
        ULONG initial_processor;
        ULONG resumed_processor;
        struct runtime_function *entry;

        callback_rundown_state = 0;
        callback_rundown_mode = 2;
        KeInitializeEvent(callback_entered_event, 0, 0);
        KeInitializeEvent(callback_release_event, 0, 0);
        if (!RtlInstallFunctionTableCallback(
                0x1003, callback_base, 0x10, seh_table_callback, 0, 0))
            return (NTSTATUS)0xc00200b1;
        initial_processor = KeGetCurrentProcessorNumber();
        if (initial_processor != 0 || seh_gs_context_fixture())
            return (NTSTATUS)0xc00200b2;
        entry = RtlLookupFunctionEntry(callback_base + 4, &image_base, 0);
        resumed_processor = KeGetCurrentProcessorNumber();
        if (!RtlDeleteFunctionTable((struct runtime_function *)0x1003))
            return (NTSTATUS)0xc00200b3;
        callback_rundown_mode = 0;
        return entry == &callback_runtime_function &&
                       image_base == callback_base &&
                       resumed_processor == 1 && callback_rundown_state == 5 &&
                       !seh_gs_context_fixture()
                   ? 0 : (NTSTATUS)0xc00200b4;
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'M')
        return seh_run_malformed_unwind_fixture();
    {
        ULONG64 callback_base = (ULONG64)(void *)&callback_runtime_function;

        if (RtlInstallFunctionTableCallback(
                0x1000, callback_base, 0x10, seh_table_callback, 0, 0) ||
            RtlInstallFunctionTableCallback(
                0x1003, callback_base, 0x80000000U,
                seh_table_callback, 0, 0))
            return (NTSTATUS)0xc0020090;
        if (!RtlInstallFunctionTableCallback(
                0x1007, callback_base, 0, seh_table_callback, 0, 0))
            return (NTSTATUS)0xc0020091;
        if (!RtlDeleteFunctionTable((struct runtime_function *)0x1007))
            return (NTSTATUS)0xc0020092;
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer &&
        registry_path->buffer[0] == restore_records_marker[0])
        return seh_run_restore_exception_records();
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer &&
        registry_path->buffer[0] == callback_install_marker[0]) {
        ULONG64 callback_base = (ULONG64)(void *)&callback_runtime_function;

        callback_runtime_function.begin_address = 0;
        callback_runtime_function.end_address = 0x10;
        callback_runtime_function.unwind_info_address = 0;
        callback_rundown_state = 0;
        callback_rundown_mode = 1;
        KeInitializeEvent(callback_entered_event, 0, 0);
        KeInitializeEvent(callback_release_event, 0, 0);
        if (!RtlInstallFunctionTableCallback(
                0x1003, callback_base, 0x10, seh_table_callback, 0, 0))
            return (NTSTATUS)0xc002005c;
        return 0;
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer &&
        registry_path->buffer[0] == callback_delete_marker[0]) {
        __atomic_fetch_or(&callback_rundown_state, 2, __ATOMIC_RELEASE);
        if (!RtlDeleteFunctionTable((struct runtime_function *)0x1003))
            return (NTSTATUS)0xc002005e;
        if (!(__atomic_load_n(&callback_rundown_state, __ATOMIC_ACQUIRE) & 4))
            return (NTSTATUS)0xc002005f;
        callback_rundown_mode = 0;
        return (NTSTATUS)__atomic_load_n(&callback_rundown_state,
                                         __ATOMIC_ACQUIRE);
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'L') {
        ULONG64 callback_base = (ULONG64)(void *)&callback_runtime_function;

        image_base = 0;
        entry = RtlLookupFunctionEntry(callback_base + 4, &image_base, 0);
        return entry == &callback_runtime_function &&
                       image_base == callback_base
                   ? 0 : (NTSTATUS)0xc0020060;
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer && registry_path->buffer[0] == 'Q') {
        const long long timeout = -20000000;
        NTSTATUS wait_status = KeWaitForSingleObject(
            callback_entered_event, 0, 0, 0, &timeout);

        return wait_status ? wait_status :
               (NTSTATUS)__atomic_load_n(&callback_rundown_state,
                                         __ATOMIC_ACQUIRE);
    }
    if (registry_path && registry_path->length == sizeof(unsigned short) &&
        registry_path->buffer &&
        registry_path->buffer[0] == raise_registry_marker[0])
        return seh_run_pool_raise_fixture();
    {
        NTSTATUS status = seh_run_epilogue_matrix();

        if (!status)
            status = seh_run_unwind_metadata_matrix();
        if (status)
            return status;
    }
    {
        for (ULONG selector = 0; selector < 256; ++selector)
            if (seh_switch_copy_fixture(selector))
                return (NTSTATUS)0xc0020210;
        for (ULONG selector = 0; selector < 256; ++selector)
            if (seh_switch_spilled_fixture(selector))
                return (NTSTATUS)0xc0020213;
        {
            ULONG64 fixture_base = 0;

            if (!RtlLookupFunctionEntry((ULONG64)seh_switch_divergent_case,
                                        &fixture_base, 0))
                return (NTSTATUS)0xc0020211;
            for (ULONG index = 0; index < 4; ++index)
                if (seh_switch_divergent_table[index] !=
                    (ULONG)((ULONG64)seh_switch_divergent_case - fixture_base))
                    return (NTSTATUS)0xc0020212;
        }
        ULONG import_abi_result = seh_import_abi_fixture();

        if (import_abi_result)
            return (NTSTATUS)(0xc0020200 | import_abi_result);
        ULONG gs_context_result = seh_gs_context_fixture();

        if (gs_context_result)
            return (NTSTATUS)(0xc00200a0 | gs_context_result);
    }
    if (!force_base_relocation)
        return (NTSTATUS)0xc0020001;
    if (!seh_frame_fixture(1))
        return (NTSTATUS)0xc0020006;
    entry = RtlLookupFunctionEntry((ULONG64)(void *)&DriverEntry + 4,
                                   &image_base, 0);
    if (!entry || !image_base)
        return (NTSTATUS)0xc0020002;
    RtlCaptureContext(&context);
    if (!context.rip)
        return (NTSTATUS)0xc0020014;
    if (!context.rsp)
        return (NTSTATUS)0xc0020015;
    if (!(context.eflags & 0x200))
        return (NTSTATUS)0xc0020016;
    if (*(USHORT *)((unsigned char *)&context + 0x38) != 0x10)
        return (NTSTATUS)0xc0020017;
    if (*(USHORT *)((unsigned char *)&context + 0x42) != 0x18)
        return (NTSTATUS)0xc0020018;
    {
        NTSTATUS status = seh_run_extended_context_fixture();

        if (status)
            return status;
    }
    {
        ULONG64 table_address = (ULONG64)(void *)seh_scope_table;
        ULONG64 filter_address = (ULONG64)(void *)seh_scope_filter;
        ULONG64 termination_address =
            (ULONG64)(void *)seh_scope_termination;
        ULONG64 no_endbr_filter_address =
            (ULONG64)(void *)seh_no_endbr_scope_filter;
        ULONG64 no_endbr_termination_address =
            (ULONG64)(void *)seh_no_endbr_scope_termination;
        ULONG64 scope_low = table_address < filter_address ?
                            table_address : filter_address;
        ULONG64 scope_base;
        static struct exception_record scope_record;
        static struct seh_dispatcher_context scope_dispatcher;

        zero_exception_record(&scope_record);
        scope_dispatcher.control_pc = 0;
        scope_dispatcher.image_base = 0;
        scope_dispatcher.function_entry = 0;
        scope_dispatcher.establisher_frame = 0;
        scope_dispatcher.target_ip = 0;
        scope_dispatcher.context_record = 0;
        scope_dispatcher.language_handler = 0;
        scope_dispatcher.handler_data = 0;
        scope_dispatcher.history_table = 0;
        scope_dispatcher.scope_index = 0;
        scope_dispatcher.fill0 = 0;
        if (termination_address < scope_low)
            scope_low = termination_address;
        if (no_endbr_filter_address < scope_low)
            scope_low = no_endbr_filter_address;
        if (no_endbr_termination_address < scope_low)
            scope_low = no_endbr_termination_address;
        scope_base = scope_low - 0x1000;
        seh_scope_table[0] = 1;
        seh_scope_table[1] = 0x10;
        seh_scope_table[2] = 0x20;
        seh_scope_table[3] = (ULONG)((ULONG64)(void *)seh_scope_filter -
                                     scope_base);
        seh_scope_table[4] = 0x30;
        scope_record.code = 0xe7654321;
        scope_dispatcher.control_pc = scope_base + 0x14;
        scope_dispatcher.image_base = scope_base;
        scope_dispatcher.establisher_frame = 0x12345678;
        scope_dispatcher.context_record = &context;
        scope_dispatcher.handler_data = seh_scope_table;
        seh_scope_expected_context = &context;
        seh_scope_filter_calls = 0;
        seh_scope_filter_disposition = 0;
        scope_dispatcher.scope_index = 1;
        if (__C_specific_handler(&scope_record, 0x12345678, &context,
                                 &scope_dispatcher) != 1 ||
            seh_scope_filter_calls)
            return (NTSTATUS)0xc0020081;
        {
            ULONG empty_scope_table = 0;

            scope_dispatcher.scope_index = 0;
            scope_dispatcher.handler_data = &empty_scope_table;
            if (__C_specific_handler(&scope_record, 0x12345678, &context,
                                     &scope_dispatcher) != 1)
                return (NTSTATUS)0xc0020082;
            scope_dispatcher.handler_data = seh_scope_table;
        }
        if (__C_specific_handler(&scope_record, 0x12345678, &context,
                                 &scope_dispatcher) != 1 ||
            seh_scope_filter_calls != 1)
            return (NTSTATUS)0xc0020061;
        scope_dispatcher.control_pc = scope_base + 0x25;
        seh_scope_filter_calls = 0;
        if (__C_specific_handler(&scope_record, 0x12345678, &context,
                                 &scope_dispatcher) != 1 ||
            seh_scope_filter_calls)
            return (NTSTATUS)0xc0020062;
        scope_dispatcher.control_pc = scope_base + 0x14;
        seh_scope_filter_calls = 0;
        seh_scope_filter_disposition = -1;
        if (__C_specific_handler(&scope_record, 0x12345678, &context,
                                 &scope_dispatcher) != 0 ||
            seh_scope_filter_calls != 1)
            return (NTSTATUS)0xc0020063;

        seh_scope_table[3] = (ULONG)(termination_address - scope_base);
        seh_scope_table[4] = 0;
        scope_record.flags = 0x22;
        scope_dispatcher.scope_index = 0;
        scope_dispatcher.target_ip = scope_base + 0x25;
        seh_scope_termination_calls = 0;
        seh_scope_termination_frame = 0;
        if (__C_specific_handler(&scope_record, 0x87654321, &context,
                                 &scope_dispatcher) != 1 ||
            seh_scope_termination_calls != 1 ||
            seh_scope_termination_frame != 0x87654321 ||
            scope_dispatcher.scope_index != 1)
            return (NTSTATUS)0xc0020067;

        scope_dispatcher.scope_index = 0;
        scope_dispatcher.target_ip = scope_base + 0x18;
        seh_scope_termination_calls = 0;
        if (__C_specific_handler(&scope_record, 0x87654321, &context,
                                 &scope_dispatcher) != 1 ||
            seh_scope_termination_calls)
            return (NTSTATUS)0xc0020068;

        if (*(ULONG *)(void *)seh_no_endbr_scope_filter == 0xfa1e0ff3U ||
            *(ULONG *)(void *)seh_no_endbr_scope_termination == 0xfa1e0ff3U)
            return (NTSTATUS)0xc0020083;
        seh_scope_table[0] = 1;
        seh_scope_table[1] = 0x10;
        seh_scope_table[2] = 0x20;
        seh_scope_table[3] = (ULONG)(no_endbr_filter_address - scope_base);
        seh_scope_table[4] = 0x30;
        scope_record.flags = 0;
        scope_record.code = 0xe7654321;
        scope_dispatcher.scope_index = 0;
        scope_dispatcher.control_pc = scope_base + 0x14;
        seh_no_endbr_filter_calls = 0;
        if (__C_specific_handler(&scope_record, 0x12345678, &context,
                                 &scope_dispatcher) != 1 ||
            seh_no_endbr_filter_calls != 1)
            return (NTSTATUS)0xc0020084;

        seh_scope_table[3] =
            (ULONG)(no_endbr_termination_address - scope_base);
        seh_scope_table[4] = 0;
        scope_record.flags = 0x22;
        scope_dispatcher.scope_index = 0;
        scope_dispatcher.target_ip = scope_base + 0x25;
        seh_no_endbr_termination_calls = 0;
        seh_no_endbr_termination_frame = 0;
        if (__C_specific_handler(&scope_record, 0x87654321, &context,
                                 &scope_dispatcher) != 1 ||
            seh_no_endbr_termination_calls != 1 ||
            seh_no_endbr_termination_frame != 0x87654321)
            return (NTSTATUS)0xc0020085;
    }
    {
        static __attribute__((aligned(16))) struct seh_context restore_context;
        struct seh_restore_observed observed;
        static const unsigned char expected_xmm6[16] = {
            0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77,
            0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        };

        RtlCaptureContext(&restore_context);
        if (!seh_restore_context_fixture(&restore_context, &observed,
                                         RtlRestoreContext, &observed))
            return (NTSTATUS)0xc0020015;
        if (observed.rax != 0x76543210abcdef01ULL)
            return (NTSTATUS)(0xc0021600 | ((ULONG)observed.rax & 0xff));
        if ((observed.eflags & 0x203) != 0x203)
            return (NTSTATUS)0xc0020017;
        if (observed.r10 != 0x13579bdf2468ace0ULL)
            return (NTSTATUS)(0xc0025b00 | ((ULONG)observed.r10 & 0xffffff));
        for (ULONG index = 0; index < sizeof(expected_xmm6); ++index)
            if (observed.xmm6[index] != expected_xmm6[index])
                return (NTSTATUS)(0xc0020020 + index);
        if (observed.mxcsr != 0x1f80 || observed.x87_control_word != 0x037f)
            return (NTSTATUS)0xc0020035;
        for (ULONG index = 0; index < sizeof(expected_xmm6); ++index)
            if (observed.xmm15[index] != expected_xmm6[index])
                return (NTSTATUS)(0xc0020036 + index);
        observed_restore_rax = observed.rax;
    }

    dynamic_base = (ULONG64)(void *)dynamic_unwind - 0x100;
    dynamic_table[0].begin_address = 0x10;
    dynamic_table[0].end_address = 0x20;
    dynamic_table[0].unwind_info_address = 0x100;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020003;
    image_base = 0;
    entry = RtlLookupFunctionEntry(dynamic_base + 0x14, &image_base, 0);
    if (entry != &dynamic_table[0] || image_base != dynamic_base)
        return (NTSTATUS)0xc0020004;
    {
        static struct unwind_history_table history;

        history.count = 0;
        history.local_hint = 0;
        history.global_hint = 0;
        history.search = 0;
        history.once = 1;
        history.low_address = ~(ULONG64)0;
        history.high_address = 0;

        image_base = 0;
        if (RtlLookupFunctionEntry(dynamic_base + 0x14, &image_base,
                                   &history) != &dynamic_table[0] ||
            history.count != 1 || history.low_address != dynamic_base + 0x10)
            return (NTSTATUS)0xc0020021;
        history.search = 1;
        image_base = 0;
        if (RtlLookupFunctionEntry(dynamic_base + 0x14, &image_base,
                                   &history) != &dynamic_table[0] ||
            image_base != dynamic_base)
            return (NTSTATUS)0xc0020022;
    }
    stack_return = 0x123456789abcdef0ULL;
    context.rsp = (ULONG64)(void *)&stack_return;
    handler_data = 0;
    if (RtlVirtualUnwind(0, dynamic_base, dynamic_base + 0x14,
                         &dynamic_table[0], &context, &handler_data, &frame, 0) ||
        context.rip != stack_return ||
        context.rsp != (ULONG64)(void *)(&stack_return + 1))
        return (NTSTATUS)0xc0020007;
    if (!RtlDeleteFunctionTable(dynamic_table) ||
        RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020005;
    dynamic_table[0].begin_address = 0x30;
    dynamic_table[0].end_address = 0x40;
    dynamic_table[0].unwind_info_address = 0x100;
    dynamic_table[1].begin_address = 0x10;
    dynamic_table[1].end_address = 0x20;
    dynamic_table[1].unwind_info_address = 0x100;
    if (!RtlAddFunctionTable(dynamic_table, 2, dynamic_base))
        return (NTSTATUS)0xc0020086;
    image_base = 0;
    if (RtlLookupFunctionEntry(dynamic_base + 0x14, &image_base, 0) !=
            &dynamic_table[1] || image_base != dynamic_base)
        return (NTSTATUS)0xc0020087;
    image_base = 0;
    if (RtlLookupFunctionEntry(dynamic_base + 0x34, &image_base, 0) !=
            &dynamic_table[0] || image_base != dynamic_base)
        return (NTSTATUS)0xc0020088;
    image_base = 0;
    entry = RtlLookupFunctionEntry(dynamic_base + 0x24, &image_base, 0);
    if (entry && image_base == dynamic_base)
        return entry == &dynamic_table[0] ? (NTSTATUS)0xc0028901 :
               entry == &dynamic_table[1] ? (NTSTATUS)0xc0028902 :
                                             (NTSTATUS)0xc00289ff;
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002008a;
    {
        static __attribute__((aligned(16))) struct seh_context malformed_context;
        ULONG64 malformed_base = (ULONG64)(void *)malformed_unwind - 0x100;
        ULONG64 malformed_return = 0x123456789abcdef0ULL;
        ULONG64 original_rip;
        ULONG64 original_rsp = (ULONG64)(void *)&malformed_return;

        malformed_unwind[0] = 2;
        malformed_unwind[1] = 0;
        malformed_unwind[2] = 0;
        malformed_unwind[3] = 0;
        dynamic_table[0].begin_address = 0x10;
        dynamic_table[0].end_address = 0x20;
        dynamic_table[0].unwind_info_address = 0x100;
        if (!RtlAddFunctionTable(dynamic_table, 1, malformed_base))
            return (NTSTATUS)0xc002006d;
        *(ULONG *)(void *)((unsigned char *)&malformed_context + 0x30) =
            0x0010000f;
        malformed_context.rip = malformed_base + 0x14;
        malformed_context.rsp = original_rsp;
        original_rip = malformed_context.rip;
        handler_data = (void *)1;
        if (RtlVirtualUnwind(0, malformed_base, malformed_context.rip,
                             &dynamic_table[0], &malformed_context,
                             &handler_data, &frame, 0) ||
            malformed_context.rip != malformed_return ||
            malformed_context.rsp != original_rsp + sizeof(ULONG64) ||
            handler_data != (void *)1)
            return (NTSTATUS)0xc002006e;

        malformed_unwind[0] = 3;
        malformed_context.rip = original_rip;
        malformed_context.rsp = original_rsp;
        handler_data = (void *)1;
        if (RtlVirtualUnwind(0, malformed_base, malformed_context.rip,
                             &dynamic_table[0], &malformed_context,
                             &handler_data, &frame, 0) ||
            malformed_context.rip != original_rip ||
            malformed_context.rsp != original_rsp || handler_data)
            return (NTSTATUS)0xc0020070;
        {
            static const struct {
                UCHAR version_flags;
                UCHAR prologue_size;
                UCHAR code_count;
                UCHAR frame_register_offset;
                USHORT code;
            } invalid_cases[] = {
                { 0x29, 0, 0, 0, 0 }, /* Chain and exception handler flags. */
                { 1, 0, 0, 0x10, 0 }, /* Frame offset without a register. */
                { 1, 0, 0, 1, 0 }, /* Volatile frame register. */
                { 1, 0, 1, 0, 0x0101 }, /* Code offset beyond prologue. */
                { 1, 0, 1, 0, 0x2100 }, /* Invalid ALLOC_LARGE OpInfo. */
                { 1, 0, 1, 0, 0x1100 }, /* Truncated ALLOC_LARGE slots. */
                { 1, 0, 1, 0, 0x5300 }, /* SET_FPREG without a frame register. */
                { 1, 0, 2, 0, 0x0500 }, /* Truncated SAVE_NONVOL_FAR. */
                { 1, 0, 2, 0, 0x5900 }, /* Truncated SAVE_XMM128_FAR. */
                { 1, 0, 1, 0, 0x4900 }, /* Truncated SAVE_XMM128. */
                { 1, 0, 2, 0, 0x0700 }, /* Truncated spare code. */
                { 1, 0, 1, 0, 0x2a00 }, /* PUSH_MACHFRAME OpInfo > 1. */
                { 0x81, 0, 0, 0, 0 }, /* Reserved version/flag bits. */
            };

            for (ULONG index = 0;
                 index < sizeof(invalid_cases) / sizeof(invalid_cases[0]);
                 ++index) {
                malformed_unwind[0] = invalid_cases[index].version_flags;
                malformed_unwind[1] = invalid_cases[index].prologue_size;
                malformed_unwind[2] = invalid_cases[index].code_count;
                malformed_unwind[3] =
                    invalid_cases[index].frame_register_offset;
                *(USHORT *)(void *)(malformed_unwind + 4) =
                    invalid_cases[index].code;
                *(ULONG *)(void *)(malformed_unwind + 8) = 0;
                malformed_context.rip = original_rip;
                malformed_context.rsp = original_rsp;
                handler_data = (void *)1;
                if (RtlVirtualUnwind(0, malformed_base, original_rip,
                                     &dynamic_table[0], &malformed_context,
                                     &handler_data, &frame, 0) ||
                    malformed_context.rip != original_rip ||
                    malformed_context.rsp != original_rsp || handler_data)
                    return (NTSTATUS)(0xc0028300 | index);
            }
        }
        {
            static const struct runtime_function invalid_chains[] = {
                { 0x20, 0x10, 0x100 }, /* Reversed chained range. */
                { 0x10, 0x10, 0x100 }, /* Empty chained range. */
                { 0x10, 0x20, 0x101 }, /* Misaligned chained unwind RVA. */
            };

            malformed_unwind[0] = 0x21;
            malformed_unwind[1] = 0;
            malformed_unwind[2] = 0;
            malformed_unwind[3] = 0;
            for (ULONG index = 0;
                 index < sizeof(invalid_chains) / sizeof(invalid_chains[0]);
                 ++index) {
                *(struct runtime_function *)(void *)(malformed_unwind + 4) =
                    invalid_chains[index];
                malformed_context.rip = original_rip;
                malformed_context.rsp = original_rsp;
                handler_data = (void *)1;
                if (RtlVirtualUnwind(0, malformed_base, original_rip,
                                     &dynamic_table[0], &malformed_context,
                                     &handler_data, &frame, 0) ||
                    malformed_context.rip != original_rip ||
                    malformed_context.rsp != original_rsp || handler_data)
                    return (NTSTATUS)(0xc0028400 | index);
            }
        }
        if (!RtlDeleteFunctionTable(dynamic_table))
            return (NTSTATUS)0xc002006f;
    }
    {
        static __attribute__((aligned(16))) struct seh_context epilogue_context;
        static ULONG64 epilogue_stack[4];
        ULONG64 epilogue_base =
            (ULONG64)(void *)v2_epilogue_unwind - 0x10000;

        v2_epilogue_unwind[0] = 2;
        v2_epilogue_unwind[1] = 0;
        v2_epilogue_unwind[2] = 1;
        v2_epilogue_unwind[3] = 0;
        *(USHORT *)(void *)(v2_epilogue_unwind + 4) = 0x1601;
        dynamic_table[0].begin_address = (ULONG)(
            (ULONG64)(void *)seh_v2_epilogue_fixture - epilogue_base);
        dynamic_table[0].end_address = (ULONG)(
            (ULONG64)(void *)&seh_v2_epilogue_end - epilogue_base);
        dynamic_table[0].unwind_info_address = 0x10000;
        if (!RtlAddFunctionTable(dynamic_table, 1, epilogue_base))
            return (NTSTATUS)0xc0020071;
        seh_v2_epilogue_fixture();
        if (!seh_v2_epilogue_rsp || !seh_v2_epilogue_return)
            return (NTSTATUS)0xc0020072;
        epilogue_stack[1] = seh_v2_epilogue_return;
        *(ULONG *)(void *)&epilogue_context = 0x0010000f;
        epilogue_context.rip = (ULONG64)(void *)&seh_v2_epilogue_end - 1;
        epilogue_context.rsp = (ULONG64)(void *)&epilogue_stack[1];
        handler_data = (void *)1;
        RtlVirtualUnwind(0, epilogue_base, epilogue_context.rip,
                         &dynamic_table[0], &epilogue_context,
                         &handler_data, &frame, 0);
        if (epilogue_context.rip != seh_v2_epilogue_return)
            return (NTSTATUS)0xc0020075;
        if (epilogue_context.rsp != (ULONG64)(void *)&epilogue_stack[2])
            return (NTSTATUS)(0xc0027600 |
                              ((ULONG)epilogue_context.rsp & 0xff));
        if (handler_data != (void *)1)
            return (NTSTATUS)0xc0020077;
        if (!RtlDeleteFunctionTable(dynamic_table))
            return (NTSTATUS)0xc0020074;
    }
    dynamic_base = (ULONG64)(void *)handler_unwind - 0x10000;
    handler_unwind[0] = 1;
    handler_unwind[1] = 4;
    handler_unwind[2] = 1;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x3204;
    dynamic_table[0].begin_address = 0x10;
    dynamic_table[0].end_address = 0x20;
    dynamic_table[0].unwind_info_address = 0x10000;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020040;
    {
        ULONG64 unwind_stack[6];

        unwind_stack[0] = 0x123456789abcdef0ULL;
        unwind_stack[1] = 0;
        unwind_stack[2] = 0;
        unwind_stack[3] = 0;
        unwind_stack[4] = 0xfedcba9876543210ULL;
        unwind_stack[5] = 0;

        context.rsp = (ULONG64)(void *)&unwind_stack[0];
        context.rip = dynamic_base + 0x10;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rip != unwind_stack[0] ||
            context.rsp != (ULONG64)(void *)&unwind_stack[1])
            return (NTSTATUS)0xc0020041;

        context.rsp = (ULONG64)(void *)&unwind_stack[0];
        context.rip = dynamic_base + 0x14;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rip != unwind_stack[4] ||
            context.rsp != (ULONG64)(void *)&unwind_stack[5])
            return (NTSTATUS)0xc0020042;

        handler_unwind[1] = 8;
        handler_unwind[2] = 3;
        *(USHORT *)(void *)(handler_unwind + 4) = 0x0108;
        *(USHORT *)(void *)(handler_unwind + 6) = 4;
        *(USHORT *)(void *)(handler_unwind + 8) = 0x3001;
        unwind_stack[0] = 0;
        unwind_stack[1] = 0;
        unwind_stack[2] = 0;
        unwind_stack[3] = 0;
        unwind_stack[4] = 0x8877665544332211ULL;
        unwind_stack[5] = 0x1029384756abcdefULL;
        context.rsp = (ULONG64)(void *)&unwind_stack[0];
        context.rip = dynamic_base + 0x18;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rbx != unwind_stack[4] ||
            context.rip != unwind_stack[5] ||
            context.rsp != (ULONG64)(void *)&unwind_stack[6])
            return (NTSTATUS)0xc0020059;

        handler_unwind[2] = 6;
        *(USHORT *)(void *)(handler_unwind + 4) = 0x3508;
        *(ULONG *)(void *)(handler_unwind + 6) = 0x20;
        *(USHORT *)(void *)(handler_unwind + 10) = 0x6901;
        *(ULONG *)(void *)(handler_unwind + 12) = 0x40;
        {
            ULONG64 pointer_stack[12] __attribute__((aligned(16)));
            struct seh_context_pointers context_pointers;
            volatile unsigned char *pointer_bytes =
                (volatile unsigned char *)pointer_stack;
            volatile unsigned char *context_pointer_bytes =
                (volatile unsigned char *)&context_pointers;
            ULONG64 return_address = 0x1122334455667788ULL;

            for (ULONG index = 0; index < sizeof(pointer_stack); ++index)
                pointer_bytes[index] = 0;
            for (ULONG index = 0; index < sizeof(context_pointers); ++index)
                context_pointer_bytes[index] = 0;
            pointer_stack[0] = return_address;
            pointer_stack[4] = 0x8877665544332211ULL;
            pointer_stack[8] = 0xfedcba9876543210ULL;
            pointer_stack[9] = 0x0123456789abcdefULL;
            context.rsp = (ULONG64)(void *)&pointer_stack[0];
            context.rip = dynamic_base + 0x18;
            handler_data = 0;
            ULONG context_pointer_failures = 0;
            if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                                 &dynamic_table[0], &context, &handler_data,
                                 &frame, &context_pointers))
                context_pointer_failures |= 1U << 0;
            if (context.rip != return_address)
                context_pointer_failures |= 1U << 1;
            if (context.rsp != (ULONG64)(void *)&pointer_stack[1])
                context_pointer_failures |= 1U << 2;
            if (context.rbx != pointer_stack[4])
                context_pointer_failures |= 1U << 3;
            if (context_pointers.integer[3])
                context_pointer_failures |= 1U << 4;
            if (context_pointers.integer[4])
                context_pointer_failures |= 1U << 5;
            if (context_pointers.floating[6] != &pointer_stack[8])
                context_pointer_failures |= 1U << 6;
            if (context_pointers.integer[5] || context_pointers.floating[5])
                context_pointer_failures |= 1U << 7;
            if (context_pointer_failures)
                return (NTSTATUS)(0xc0060000 | context_pointer_failures);
        }

        handler_unwind[2] = 4;
        *(USHORT *)(void *)(handler_unwind + 4) = 0x1108;
        *(ULONG *)(void *)(handler_unwind + 6) = 0x20;
        *(USHORT *)(void *)(handler_unwind + 10) = 0x3001;
        unwind_stack[0] = 0;
        unwind_stack[1] = 0;
        unwind_stack[2] = 0;
        unwind_stack[3] = 0;
        unwind_stack[4] = 0x8877665544332211ULL;
        unwind_stack[5] = 0x1029384756abcdefULL;
        context.rsp = (ULONG64)(void *)&unwind_stack[0];
        context.rip = dynamic_base + 0x18;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rbx != unwind_stack[4] ||
            context.rip != unwind_stack[5] ||
            context.rsp != (ULONG64)(void *)&unwind_stack[6])
            return (NTSTATUS)0xc002005a;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020043;
    handler_unwind[0] = 1;
    handler_unwind[1] = 4;
    handler_unwind[2] = 1;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x0a04;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020044;
    {
        ULONG64 machine_stack[6];

        machine_stack[0] = 0x123456789abcdef0ULL;
        machine_stack[1] = 0x10;
        machine_stack[2] = 0x202;
        machine_stack[3] = 0x1111222233334444ULL;
        machine_stack[4] = 0x18;
        machine_stack[5] = 0;
        context.rsp = (ULONG64)(void *)&machine_stack[0];
        context.rip = dynamic_base + 0x14;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) ||
            context.rip != machine_stack[0] ||
            context.rsp != machine_stack[3])
            return (NTSTATUS)0xc0020045;
    }
    *(USHORT *)(void *)(handler_unwind + 4) = 0x1a04;
    {
        ULONG64 machine_stack[6];

        machine_stack[0] = 0xdeadbeef;
        machine_stack[1] = 0x0fedcba987654321ULL;
        machine_stack[2] = 0x10;
        machine_stack[3] = 0x202;
        machine_stack[4] = 0x5555666677778888ULL;
        machine_stack[5] = 0x18;
        context.rsp = (ULONG64)(void *)&machine_stack[0];
        context.rip = dynamic_base + 0x14;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) ||
            context.rip != machine_stack[1] ||
            context.rsp != machine_stack[4])
            return (NTSTATUS)0xc0020046;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020047;
    handler_unwind[0] = 1;
    handler_unwind[1] = 1;
    handler_unwind[2] = 1;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x3001;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020048;
    {
        ULONG64 stack[3];

        stack[0] = 0x1122334455667788ULL;
        stack[1] = 0x8877665544332211ULL;
        stack[2] = 0;
        context.rsp = (ULONG64)(void *)&stack[0];
        context.rip = dynamic_base + 0x14;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rbx != stack[0] ||
            context.rip != stack[1] ||
            context.rsp != (ULONG64)(void *)&stack[2])
            return (NTSTATUS)0xc0020049;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002004a;

    handler_unwind[1] = 8;
    handler_unwind[2] = 6;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x3508;
    *(ULONG *)(void *)(handler_unwind + 6) = 0x20;
    *(USHORT *)(void *)(handler_unwind + 10) = 0x6901;
    *(ULONG *)(void *)(handler_unwind + 12) = 0x40;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020082;
    {
        ULONG64 pointer_stack[12] __attribute__((aligned(16)));
        struct seh_context_pointers context_pointers;
        volatile unsigned char *pointer_bytes =
            (volatile unsigned char *)pointer_stack;
        volatile unsigned char *context_pointer_bytes =
            (volatile unsigned char *)&context_pointers;
        ULONG64 return_address = 0x1122334455667788ULL;

        for (ULONG index = 0; index < sizeof(pointer_stack); ++index)
            pointer_bytes[index] = 0;
        for (ULONG index = 0; index < sizeof(context_pointers); ++index)
            context_pointer_bytes[index] = 0;
        pointer_stack[0] = return_address;
        pointer_stack[4] = 0x8877665544332211ULL;
        pointer_stack[8] = 0xfedcba9876543210ULL;
        pointer_stack[9] = 0x0123456789abcdefULL;
        context.rsp = (ULONG64)(void *)&pointer_stack[0];
        context.rip = dynamic_base + 0x18;
        handler_data = 0;
        ULONG context_pointer_failures = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, &context_pointers))
            context_pointer_failures |= 1U << 0;
        if (context.rip != return_address)
            context_pointer_failures |= 1U << 1;
        if (context.rsp != (ULONG64)(void *)&pointer_stack[1])
            context_pointer_failures |= 1U << 2;
        if (context.rbx != pointer_stack[4])
            context_pointer_failures |= 1U << 3;
        if (context_pointers.integer[3])
            context_pointer_failures |= 1U << 4;
        if (context_pointers.integer[4])
            context_pointer_failures |= 1U << 5;
        if (context_pointers.floating[6] != &pointer_stack[8])
            context_pointer_failures |= 1U << 6;
        if (context_pointers.integer[5] || context_pointers.floating[5])
            context_pointer_failures |= 1U << 7;
        if (context_pointer_failures)
            return (NTSTATUS)(0xc0060000 | context_pointer_failures);
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020084;

    handler_unwind[1] = 1;
    handler_unwind[2] = 3;
    *(USHORT *)(void *)(handler_unwind + 4) = 0xd501;
    *(ULONG *)(void *)(handler_unwind + 6) = 0x40;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc002004e;
    {
        ULONG64 stack[10];

        for (ULONG index = 0; index < 10; ++index)
            stack[index] = 0;
        stack[8] = 0x1234fedc5678ba90ULL;
        stack[0] = 0x87654321abcdef01ULL;
        context.rsp = (ULONG64)(void *)&stack[0];
        context.rip = dynamic_base + 0x14;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.r13 != stack[8] ||
            context.rip != stack[0] ||
            context.rsp != (ULONG64)(void *)&stack[1])
            return (NTSTATUS)0xc002004f;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020050;

    handler_unwind[1] = 1;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x6901;
    *(ULONG *)(void *)(handler_unwind + 6) = 0x40;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020051;
    {
        ULONG64 stack[12];
        static const UCHAR expected_xmm6[16] = {
            0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
            0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0,
        };

        for (ULONG index = 0; index < 12; ++index)
            stack[index] = 0;
        stack[8] = 0x9897969594939291ULL;
        stack[9] = 0xa09f9e9d9c9b9a99ULL;
        stack[0] = 0x87654321abcdef01ULL;
        context.rsp = (ULONG64)(void *)&stack[0];
        context.rip = dynamic_base + 0x14;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rip != stack[0] ||
            context.rsp != (ULONG64)(void *)&stack[1])
            return (NTSTATUS)0xc0020052;
        for (ULONG index = 0; index < sizeof(expected_xmm6); ++index)
            if (((volatile UCHAR *)&context)[0x200 + index] !=
                expected_xmm6[index])
                return (NTSTATUS)(0xc0025100 | index);
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020053;
    handler_unwind[1] = 4;
    handler_unwind[2] = 1;
    handler_unwind[3] = 0x25;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x0304;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020056;
    {
        ULONG64 stack[4];

        stack[0] = 0;
        stack[1] = 0xabcdef9876543210ULL;
        stack[2] = 0;
        stack[3] = 0;
        context.rsp = (ULONG64)(void *)&stack[0];
        context.rbp = (ULONG64)(void *)&stack[1] + 0x20;
        context.rip = dynamic_base + 0x14;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rip != stack[1] ||
            context.rsp != (ULONG64)(void *)&stack[2])
            return (NTSTATUS)0xc0020057;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020058;
    handler_unwind[0] = 1;
    handler_unwind[1] = 9;
    handler_unwind[2] = 2;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x3209;
    *(USHORT *)(void *)(handler_unwind + 6) = 0x3005;
    dynamic_table[0].begin_address =
        (ULONG)((ULONG64)(void *)seh_epilogue_fixture - dynamic_base);
    dynamic_table[0].end_address =
        (ULONG)((ULONG64)(void *)&seh_epilogue_end - dynamic_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020064;
    {
        ULONG64 epilogue_stack[6];

        epilogue_stack[0] = 0;
        epilogue_stack[1] = 0;
        epilogue_stack[2] = 0;
        epilogue_stack[3] = 0;
        epilogue_stack[4] = 0x1122334455667788ULL;
        epilogue_stack[5] = 0x8877665544332211ULL;
        context.rsp = (ULONG64)(void *)&epilogue_stack[0];
        context.rbx = 0xdeadbeefcafebabeULL;
        context.rip = (ULONG64)(void *)&seh_epilogue_return;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) ||
            context.rbx != epilogue_stack[4] ||
            context.rip != epilogue_stack[5] ||
            context.rsp != (ULONG64)(void *)&epilogue_stack[6] ||
            handler_data)
            return (NTSTATUS)0xc0020065;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020066;
    dynamic_base = (ULONG64)(void *)&callback_runtime_function;
    callback_runtime_function.begin_address = 0;
    callback_runtime_function.end_address = 0x10;
    callback_runtime_function.unwind_info_address = 0;
    if (!RtlInstallFunctionTableCallback(0x1003, dynamic_base, 0x10,
                                        seh_table_callback, 0, 0))
        return (NTSTATUS)0xc0020008;
    image_base = 0;
    entry = RtlLookupFunctionEntry(dynamic_base + 4, &image_base, 0);
    if (entry != &callback_runtime_function || image_base != dynamic_base)
        return (NTSTATUS)0xc0020009;
    if (!RtlDeleteFunctionTable((struct runtime_function *)0x1003) ||
        RtlDeleteFunctionTable((struct runtime_function *)0x1003))
        return (NTSTATUS)0xc002000a;
    dynamic_base = (ULONG64)(void *)handler_unwind - 0x10000;
    handler_unwind[0] = 1;
    handler_unwind[1] = 4;
    handler_unwind[2] = 2;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x6804;
    *(USHORT *)(void *)(handler_unwind + 6) = 2;
    dynamic_table[0].begin_address = 0x50;
    dynamic_table[0].end_address = 0x60;
    dynamic_table[0].unwind_info_address = 0x10000;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020038;
    {
        ULONG64 stack[6];
        static const UCHAR expected_xmm6[16] = {
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
            0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
        };
        ULONG64 low = 0x3837363534333231ULL;
        ULONG64 high = 0x403f3e3d3c3b3a39ULL;

        stack[0] = 0xabcdef0123456789ULL;
        stack[4] = low;
        stack[5] = high;
        context.rsp = (ULONG64)(void *)&stack[0];
        context.rip = dynamic_base + 0x54;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[0], &context, &handler_data,
                             &frame, 0) || context.rip != stack[0])
            return (NTSTATUS)0xc0020039;
        for (ULONG index = 0; index < sizeof(expected_xmm6); ++index)
            if (((volatile UCHAR *)&context)[0x200 + index] !=
                expected_xmm6[index])
                return (NTSTATUS)(0xc0024000 |
                                  ((ULONG)((volatile UCHAR *)&context)
                                      [0x200 + index] << 8) | index);
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002003a;
    dynamic_base = (ULONG64)(void *)handler_unwind - 0x10000;
    handler_unwind[0] = 0x19;
    handler_unwind[1] = 0;
    handler_unwind[2] = 0;
    handler_unwind[3] = 0;
    *(ULONG *)(void *)(handler_unwind + 4) =
        (ULONG)((ULONG64)(void *)seh_continue_handler - dynamic_base);
    dynamic_table[0].begin_address = 0x10;
    dynamic_table[0].end_address = 0x20;
    dynamic_table[0].unwind_info_address = 0x10000;
    dynamic_table[1].begin_address = 0x30;
    dynamic_table[1].end_address = 0x40;
    dynamic_table[1].unwind_info_address = dynamic_table[0].unwind_info_address;
    if (!RtlAddFunctionTable(dynamic_table, 2, dynamic_base))
        return (NTSTATUS)0xc002000b;
    stack_return = 0x1111222233334444ULL;
    context.rsp = (ULONG64)(void *)&stack_return;
    context.rip = dynamic_base + 0x14;
    handler_data = 0;
    {
        void *handler = RtlVirtualUnwind(
            1, dynamic_base, dynamic_base + 0x14, &dynamic_table[0], &context,
            &handler_data, &frame, 0);
        if (!handler)
            return (NTSTATUS)0xc0020010;
        if (handler != seh_continue_handler)
            return (NTSTATUS)0xc0020011;
        if (!handler_data)
            return (NTSTATUS)0xc0020012;
    }
    context.rsp = (ULONG64)(void *)&stack_return;
    context.rip = dynamic_base + 0x14;
    handler_call_count = 0;
    target_unwind_handler_count = 0;
    handler_dispositions[0] = 0;
    handler_dispositions[1] = 0;
    if (!RtlDispatchException(&record, &context))
        return (NTSTATUS)0xc002000d;
    if (context.rip != dynamic_base + 0x14)
        return (NTSTATUS)0xc002000e;
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002000f;

    dynamic_table[0].begin_address = 0x10;
    dynamic_table[0].end_address = 0x20;
    dynamic_table[0].unwind_info_address = 0x10000;
    dynamic_table[1].begin_address = 0x30;
    dynamic_table[1].end_address = 0x40;
    dynamic_table[1].unwind_info_address = dynamic_table[0].unwind_info_address;
    if (!RtlAddFunctionTable(dynamic_table, 2, dynamic_base))
        return (NTSTATUS)0xc0020010;
    image_base = 0;
    struct runtime_function *unsorted_lookup =
        RtlLookupFunctionEntry(dynamic_base + 0x34, &image_base, 0);
    if (unsorted_lookup != &dynamic_table[1] || image_base != dynamic_base)
        return (NTSTATUS)(0xc0020010 |
                          (unsorted_lookup == &dynamic_table[1] ? 1 : 0) |
                          (image_base == dynamic_base ? 2 : 0));
    {
        ULONG64 frames[3] = { dynamic_base + 0x24,
                              dynamic_base + 0x34,
                              0x5555666677778888ULL };
        handler_call_count = 0;
        handler_dispositions[0] = 1;
        handler_dispositions[1] = 0;
        context.rsp = (ULONG64)(void *)&frames[0];
        context.rip = dynamic_base + 0x14;
        if (!RtlDispatchException(&record, &context))
            return (NTSTATUS)(0xc0021200 | handler_call_count);
        if (handler_call_count != 2)
            return (NTSTATUS)0xc0020013;
        if (context.rip != dynamic_base + 0x14 ||
            context.rsp != (ULONG64)(void *)&frames[0] ||
            handler_exception_rip[0] != dynamic_base + 0x14 ||
            handler_exception_rip[1] != dynamic_base + 0x14 ||
            handler_control_pc[0] != dynamic_base + 0x14 ||
            handler_control_pc[1] != dynamic_base + 0x34 ||
            handler_walk_rip[0] != dynamic_base + 0x24 ||
            handler_walk_rip[1] != frames[2])
            return (NTSTATUS)0xc0020234;
        if (!RtlDeleteFunctionTable(dynamic_table))
            return (NTSTATUS)0xc0020011;
    }

    dynamic_table[0].begin_address = 0x10;
    dynamic_table[0].end_address = 0x20;
    dynamic_table[0].unwind_info_address = 0x10000;
    dynamic_table[1].begin_address = 0x30;
    dynamic_table[1].end_address = 0x40;
    dynamic_table[1].unwind_info_address = dynamic_table[0].unwind_info_address;
    if (!RtlAddFunctionTable(dynamic_table, 2, dynamic_base))
        return (NTSTATUS)0xc0020023;
    {
        ULONG64 frames[3] = { dynamic_base + 0x24,
                              dynamic_base + 0x34,
                              0x5555666677778888ULL };

        handler_call_count = 0;
        nested_flags_seen = 0;
        handler_dispositions[0] = 2;
        handler_dispositions[1] = 0;
        record.flags = 0;
        record.code = 0xc0000005;
        context.rsp = (ULONG64)(void *)&frames[0];
        context.rip = dynamic_base + 0x14;
        if (!RtlDispatchException(&record, &context) ||
            handler_call_count != 2 || nested_flags_seen != 1 ||
            context.rip != dynamic_base + 0x14 ||
            context.rsp != (ULONG64)(void *)&frames[0] ||
            handler_exception_rip[1] != dynamic_base + 0x14 ||
            handler_control_pc[1] != dynamic_base + 0x34 ||
            handler_walk_rip[1] != frames[2])
            return (NTSTATUS)0xc0020024;
        if (!RtlDeleteFunctionTable(dynamic_table))
            return (NTSTATUS)0xc0020025;
    }

    dynamic_base = (ULONG64)(void *)chained_unwind - 0x10000;
    chained_unwind[0] = 0x21;
    chained_unwind[1] = 0;
    chained_unwind[2] = 0;
    chained_unwind[3] = 0;
    dynamic_table[0].begin_address = 0x50;
    dynamic_table[0].end_address = 0x60;
    dynamic_table[0].unwind_info_address = 0x10020;
    dynamic_table[1].begin_address = 0x70;
    dynamic_table[1].end_address = 0x80;
    dynamic_table[1].unwind_info_address = 0x10000;
    *(ULONG *)(void *)(chained_unwind + 4) = dynamic_table[0].begin_address;
    *(ULONG *)(void *)(chained_unwind + 8) = dynamic_table[0].end_address;
    *(ULONG *)(void *)(chained_unwind + 12) =
        dynamic_table[0].unwind_info_address;
    chained_unwind[0x20] = 1;
    chained_unwind[0x21] = 4;
    chained_unwind[0x22] = 1;
    chained_unwind[0x23] = 0;
    *(USHORT *)(void *)(chained_unwind + 0x24) = 0x3204;
    if (!RtlAddFunctionTable(dynamic_table, 2, dynamic_base))
        return (NTSTATUS)0xc0020026;
    {
        ULONG64 stack[5];

        stack[0] = 0;
        stack[1] = 0;
        stack[2] = 0;
        stack[3] = 0;
        stack[4] = 0x123456789abcdef0ULL;

        context.rsp = (ULONG64)(void *)&stack[0];
        context.rip = dynamic_base + 0x74;
        handler_data = 0;
        if (RtlVirtualUnwind(0, dynamic_base, context.rip,
                             &dynamic_table[1], &context, &handler_data,
                             &frame, 0) ||
            context.rip != stack[4] ||
            context.rsp != (ULONG64)(void *)&stack[5])
            return (NTSTATUS)0xc0020027;
    }
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc0020028;
    dynamic_base = (ULONG64)(void *)handler_unwind - 0x10000;
    handler_unwind[0] = 0x19;
    handler_unwind[1] = 4;
    handler_unwind[2] = 1;
    handler_unwind[3] = 0;
    *(USHORT *)(void *)(handler_unwind + 4) = 0x4204;
    *(ULONG *)(void *)(handler_unwind + 8) =
        (ULONG)((ULONG64)(void *)seh_continue_handler - dynamic_base);
    dynamic_table[0].begin_address =
        (ULONG)((ULONG64)(void *)seh_raise_fixture - dynamic_base);
    dynamic_table[0].end_address =
        (ULONG)((ULONG64)(void *)&seh_raise_fixture_end - dynamic_base);
    dynamic_table[0].unwind_info_address = 0x10000;
    handler_call_count = 0;
    handler_dispositions[0] = 0;
    if (!RtlAddFunctionTable(dynamic_table, 1, dynamic_base))
        return (NTSTATUS)0xc0020018;
    seh_raise_result = 0;
    {
        ULONG returned = seh_trigger_software_raise();
        if (returned != 0x00d12345)
            return (NTSTATUS)(0xc0021900 | (returned & 0xff));
    }
    if (seh_raise_result != 0x5ea1ed5500d12345ULL)
        return (NTSTATUS)0xc002002c;
    if (handler_call_count != 3 || target_unwind_handler_count != 1)
        return (NTSTATUS)(0xc0022d00 | (handler_call_count & 0xff));
    if (seh_raise_observed_rsp != seh_raise_expected_rsp ||
        seh_raise_observed_rbp != seh_raise_expected_rbp)
        return (NTSTATUS)0xc002001b;
    if (!RtlDeleteFunctionTable(dynamic_table))
        return (NTSTATUS)0xc002001a;

    {
        NTSTATUS status = seh_run_hardware_fixture();

        if (status)
            return status;
    }
    {
        NTSTATUS status = seh_run_dynamic_hardware_fixture();

        if (status)
            return status;
    }
    {
        NTSTATUS status = seh_run_hardware_xmm6_fixture();

        if (status)
            return status;
    }
    seh_compiler_scope_filter_calls = 0;
    seh_compiler_scope_expected_rsp = 0;
    seh_compiler_scope_resume_rsp = 0;
    if (seh_compiler_scope_run() != 0x6f31d5ac ||
        seh_compiler_scope_filter_calls != 1 ||
        seh_compiler_scope_expected_rsp != seh_compiler_scope_resume_rsp)
        return (NTSTATUS)0xc0020069;
    seh_compiler_context_seen = 0;
    seh_compiler_finally_calls = 0;
    if (seh_compiler_generated_scope_run() != 0x6f31d5ad ||
        seh_compiler_context_seen != 1 || seh_compiler_finally_calls != 1)
        return (NTSTATUS)0xc002006a;
    if (seh_compiler_exraise_exception_run() != 0x6f31d5b3)
        return (NTSTATUS)0xc002008b;
    {
        NTSTATUS status = seh_run_null_record_target_unwind_fixture();

        if (status)
            return status;
    }
    {
        NTSTATUS status = seh_run_collided_unwind_fixture();

        if (status)
            return status;
    }

    return 0;
}
