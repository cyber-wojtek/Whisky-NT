/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned int ULONG;
typedef unsigned long long ULONG64;
typedef long NTSTATUS;

struct whisky_seh_exception_record {
    ULONG code;
};

struct whisky_seh_exception_pointers {
    struct whisky_seh_exception_record *exception_record;
    void *context_record;
};


struct seh_compiler_runtime_function {
    ULONG begin_address;
    ULONG end_address;
    ULONG unwind_info_address;
};

extern void *RtlVirtualUnwind(ULONG handler_type, ULONG64 image_base,
                              ULONG64 control_pc,
                              struct seh_compiler_runtime_function *entry,
                              void *context, void **handler_data,
                              ULONG64 *establisher_frame,
                              void *context_pointers);
extern void seh_call_ex_raise_exception(void *record);
extern volatile ULONG64 seh_exraise_expected_address;

volatile ULONG seh_compiler_context_seen;
volatile ULONG seh_compiler_finally_calls;
static ULONG64 seh_compiler_malformed_context[0x4d0 / sizeof(ULONG64) + 4];
static ULONG seh_exraise_filter_calls;
static ULONG64 seh_exraise_exception_address;

struct seh_compiler_exception_record {
    ULONG code;
    ULONG flags;
    void *record;
    void *address;
    ULONG parameter_count;
    ULONG reserved;
    ULONG64 information[15];
};

static int seh_exraise_filter(void *exception_pointers)
{
    struct seh_compiler_exception_record *record =
        *(struct seh_compiler_exception_record **)exception_pointers;

    if (record && record->code == 0xc000000d &&
        (ULONG64)record->address == seh_exraise_expected_address) {
        seh_exraise_filter_calls++;
        seh_exraise_exception_address = (ULONG64)record->address;
        return 1;
    }
    return 0;
}

__declspec(noinline) ULONG seh_compiler_exraise_exception_run(void)
{
    static struct seh_compiler_exception_record record;

    record.code = 0xc000000d;
    record.flags = 0;
    record.record = 0;
    record.address = 0;
    record.parameter_count = 0;
    seh_exraise_filter_calls = 0;
    seh_exraise_exception_address = 0;
    __try {
        seh_call_ex_raise_exception(&record);
    } __except (seh_exraise_filter(_exception_info())) {
        return seh_exraise_filter_calls == 1 &&
                       seh_exraise_exception_address != 0
                   ? 0x6f31d5b3 : 0xc003006f;
    }
    return 0xc0030070;
}

static int seh_compiler_filter(
    struct whisky_seh_exception_pointers *exception_pointers)
{
    if (exception_pointers && exception_pointers->exception_record &&
        exception_pointers->exception_record->code == 0xc000001d &&
        *(volatile ULONG64 *)((char *)exception_pointers->context_record +
                              0xc8) == 0x13579bdf2468ace0ULL)
        seh_compiler_context_seen = 1;
    return 1;
}

__declspec(noinline) ULONG seh_compiler_generated_scope_run(void)
{
    __try {
        __try {
            __asm__ volatile(
                "movabsq $0x13579bdf2468ace0, %%r10" ::: "r10");
            __asm__ volatile("ud2");
        } __finally {
            seh_compiler_finally_calls++;
        }
    } __except (seh_compiler_filter(_exception_info())) {
        return seh_compiler_context_seen &&
                       seh_compiler_finally_calls == 1
                   ? 0x6f31d5ad : 0xc003006b;
    }
    return 0xc003006c;
}

__declspec(noinline) ULONG seh_compiler_malformed_unwind_run(
    ULONG64 image_base, ULONG64 control_pc,
    struct seh_compiler_runtime_function *entry)
{
    __try {
        void *handler_data = 0;
        ULONG64 establisher_frame = 0;

        RtlVirtualUnwind(0, image_base, control_pc, entry,
                         seh_compiler_malformed_context,
                         &handler_data, &establisher_frame, 0);
    } __except (_exception_code() == 0xc00000ff) {
        return 0x6f31d5ae;
    }
    return 0xc003006e;
}
