/* SPDX-License-Identifier: GPL-2.0 */
typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef long LONG;
typedef long NTSTATUS;

#define NULL ((void *)0)
#define STATUS_SUCCESS ((NTSTATUS)0)

struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    ULONG padding;
    unsigned short *buffer;
};

__declspec(dllimport) void KeInitializeMutex(void *mutex, ULONG level);
__declspec(dllimport) void *KeInitializeEvent(void *event, UCHAR type,
                                               UCHAR initial_state);
__declspec(dllimport) LONG KeSetEvent(void *event, LONG increment,
                                      UCHAR wait);
__declspec(dllimport) LONG KeClearEvent(void *event);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *object, ULONG wait_reason, UCHAR wait_mode, UCHAR alertable,
    const long long *timeout);
__declspec(dllimport) NTSTATUS KeWaitForMultipleObjects(
    ULONG count, void **objects, ULONG wait_type, ULONG wait_reason,
    UCHAR wait_mode, UCHAR alertable, const long long *timeout,
    void *wait_blocks);
__declspec(dllimport) LONG KeReleaseMutex(void *mutex, UCHAR wait);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) UCHAR KeAlertThread(void *thread, UCHAR mode);
__declspec(dllimport) UCHAR KeTestAlertThread(UCHAR mode);
__declspec(dllimport) void KeInitializeApc(void *apc, void *thread,
                                            UCHAR environment,
                                            void *kernel_routine,
                                            void *rundown_routine,
                                            void *normal_routine,
                                            UCHAR mode, void *normal_context);
__declspec(dllimport) UCHAR KeInsertQueueApc(void *apc, void *arg1,
                                              void *arg2, LONG increment);
__declspec(dllimport) UCHAR KeRemoveQueueApc(void *apc);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);
__declspec(dllimport) void KeInitializeTimer(void *timer);
__declspec(dllimport) void KeInitializeTimerEx(void *timer, ULONG type);
__declspec(dllimport) UCHAR KeSetTimer(void *timer, long long due_time,
                                        void *dpc);
__declspec(dllimport) UCHAR KeSetTimerEx(void *timer,
                                           long long due_time,
                                           LONG period, void *dpc);
__declspec(dllimport) UCHAR KeCancelTimer(void *timer);
__declspec(dllimport) LONG KeReadStateTimer(void *timer);
__declspec(dllimport) UCHAR KeClearTimer(void *timer);
__declspec(dllimport) void *KeRegisterProcessorChangeCallback(
    void *routine, void *context, ULONG flags);
__declspec(dllimport) void KeDeregisterProcessorChangeCallback(void *handle);
__declspec(dllimport) USHORT KeQueryMaximumGroupCount(void);
struct processor_number {
    USHORT group;
    UCHAR number;
    UCHAR reserved;
};
__declspec(dllimport) ULONG KeGetProcessorIndexFromNumber(
    const struct processor_number *processor_number);
__declspec(dllimport) void KeInitializeDpc(void *dpc, void *routine,
                                            void *context);
__declspec(dllimport) UCHAR KeInsertQueueDpc(void *dpc, void *argument1,
                                              void *argument2);
__declspec(dllimport) UCHAR KeRemoveQueueDpc(void *dpc);
__declspec(dllimport) void KeRaiseIrql(UCHAR irql, UCHAR *previous);
__declspec(dllimport) UCHAR KfRaiseIrql(UCHAR irql);
__declspec(dllimport) void KeLowerIrql(UCHAR irql);
__declspec(dllimport) void KeEnterCriticalRegion(void);
__declspec(dllimport) void KeLeaveCriticalRegion(void);
__declspec(dllimport) void KeEnterGuardedRegion(void);
__declspec(dllimport) void KeLeaveGuardedRegion(void);
__declspec(dllimport) UCHAR KeAreApcsDisabled(void);
__declspec(dllimport) UCHAR KeAreAllApcsDisabled(void);
__declspec(dllimport) unsigned long long KeQueryPerformanceCounter(
    unsigned long long *frequency);
__declspec(dllimport) void *IoBuildSynchronousFsdRequest(
    ULONG major, void *device, void *buffer, ULONG length,
    long long *offset, void *event, void *iosb);
__declspec(dllimport) void *IoSetCancelRoutine(void *irp, void *routine);
__declspec(dllimport) void IoReleaseCancelSpinLock(UCHAR irql);
__declspec(dllimport) void IofCompleteRequest(void *irp, UCHAR increment);
__declspec(dllimport) void *IoAllocateIrp(UCHAR stack_size, UCHAR charge_quota);
__declspec(dllimport) void IoFreeIrp(void *irp);
__declspec(dllimport) NTSTATUS IoSetCompletionRoutineEx(
    void *device, void *irp, NTSTATUS (*callback)(void *, void *, void *),
    void *context, UCHAR on_success, UCHAR on_error, UCHAR on_cancel);
__declspec(dllimport) void *ExAllocatePoolWithTag(ULONG pool_type,
                                                  unsigned long long bytes, ULONG tag);
__declspec(dllimport) void ExFreePoolWithTag(void *allocation, ULONG tag);
__declspec(dllimport) void *IoAllocateMdl(void *address, ULONG length,
                                         UCHAR secondary, UCHAR quota, void *irp);
__declspec(dllimport) void IoFreeMdl(void *mdl);
__declspec(dllimport) void MmProbeAndLockPages(void *mdl, UCHAR mode, ULONG operation);
__declspec(dllimport) void *MmGetSystemAddressForMdlSafe(void *mdl, ULONG priority);
__declspec(dllimport) void MmUnlockPages(void *mdl);
__declspec(dllimport) void IoMarkIrpPending(void *irp);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *driver, ULONG extension_size, struct unicode_string *name,
    ULONG type, ULONG characteristics, UCHAR exclusive, void **device);
__declspec(dllimport) void IoDeleteDevice(void *device);
__declspec(dllimport) NTSTATUS IoCallDriver(void *device, void *irp);

#define STATUS_DELETE_PENDING ((NTSTATUS)0xc0000056L)
#define STATUS_PENDING ((NTSTATUS)0x103)
#define STATUS_REPARSE ((NTSTATUS)0x104)
#define STATUS_IO_REPARSE_TAG_NOT_HANDLED ((NTSTATUS)0xc0000279L)
#define IRP_MJ_CREATE 0
#define IRP_MJ_READ 3
#define IRP_MJ_WRITE 4
#define IRP_MJ_FLUSH_BUFFERS 9
#define IRP_MJ_DEVICE_CONTROL 14
#define IRP_MJ_CLOSE 2
#define IRP_SYNCHRONOUS_API 0x004
#define IRP_CREATE_OPERATION 0x080
#define IRP_CLOSE_OPERATION 0x400
#define IRP_DEFER_IO_COMPLETION 0x800
#define IO_REPARSE_TAG_MOUNT_POINT 0xa0000003UL
#define IO_REPARSE_TAG_SYMLINK 0xa000000cUL
#define IO_REPARSE_TAG_GLOBAL_REPARSE 0xa0000019UL
#define NON_PAGED_POOL_NX 0x200
#define MDL_PAGES_LOCKED 0x0002

static unsigned char mutant[0x38] __attribute__((aligned(16)));
static unsigned char notification_event[0x38] __attribute__((aligned(16)));
static unsigned char dpc_event[0x38] __attribute__((aligned(16)));
static unsigned char semantic_dpc[0x40] __attribute__((aligned(16)));
static unsigned char removed_dpc[0x40] __attribute__((aligned(16)));
static volatile ULONG semantic_dpc_calls;
static volatile ULONG semantic_dpc_error;
static volatile ULONG semantic_dpc_unload_calls;
static ULONG semantic_dpc_context = 0x6d2b91a5;
static unsigned char legacy_timer[0x40] __attribute__((aligned(16)));
struct processor_change_record {
    ULONG state;
    ULONG nt_number;
    ULONG reserved;
    USHORT group;
    UCHAR number;
    UCHAR reserved2;
};
static ULONG processor_change_calls;
static ULONG processor_change_error;
struct processor_change_test_context {
    ULONG last_number;
};

static LONG ProcessorChangeCallback(void *context,
                                    struct processor_change_record *change,
                                    LONG *callback_status)
{
    struct processor_change_test_context *test_context = context;

    if (!change || !callback_status || change->state > 1 ||
        change->nt_number != (ULONG)change->group * 64 + change->number ||
        change->state != (processor_change_calls & 1) ||
        (change->state == 0 && processor_change_calls &&
         change->nt_number <= test_context->last_number) ||
        (change->state == 1 &&
         change->nt_number != test_context->last_number))
        processor_change_error = 1;
    if (change && change->state == 0)
        test_context->last_number = change->nt_number;
    *callback_status = 0;
    ++processor_change_calls;
    return 0;
}

static NTSTATUS test_processor_change_callback(void)
{
    struct processor_change_test_context context;
    struct processor_number processor_number;
    void *registration;

    if (!KeQueryMaximumGroupCount())
        return (NTSTATUS)0xc001020fL;
    processor_number.group = 0;
    processor_number.number = 1;
    processor_number.reserved = 0;
    if (KeGetProcessorIndexFromNumber(&processor_number) != 1)
        return (NTSTATUS)0xc001020eL;
    processor_number.group = 0xffff;
    if (KeGetProcessorIndexFromNumber(&processor_number) != 0xffffffffUL)
        return (NTSTATUS)0xc001020dL;
    context.last_number = 0;
    processor_change_calls = 0;
    processor_change_error = 0;
    registration = KeRegisterProcessorChangeCallback(
        ProcessorChangeCallback, &context, 1);
    if (!registration || processor_change_error ||
        processor_change_calls < 2 || (processor_change_calls & 1))
        return (NTSTATUS)0xc0010210L;
    KeDeregisterProcessorChangeCallback(registration);
    return STATUS_SUCCESS;
}

static NTSTATUS test_legacy_timer_lifecycle(void)
{
    const long long short_due = -1000000;
    const long long timeout = -20000000;

    for (unsigned int index = 0; index < sizeof(legacy_timer); ++index)
        legacy_timer[index] = 0;
    KeInitializeTimer(legacy_timer);
    if (*(ULONG *)legacy_timer != 8 ||
        KeReadStateTimer(legacy_timer) != 0 ||
        KeCancelTimer(legacy_timer))
        return (NTSTATUS)0xc0010200L;
    if (KeSetTimer(legacy_timer, short_due, 0))
        return (NTSTATUS)0xc0010201L;
    if (!(*(unsigned char *)legacy_timer & 0x80))
        return (NTSTATUS)0xc0010204L;
    if (KeWaitForSingleObject(legacy_timer, 0x22, 0, 0, &timeout))
        return (NTSTATUS)0xc0010205L;
    if (KeReadStateTimer(legacy_timer) != 1)
        return (NTSTATUS)0xc0010206L;
    if (KeCancelTimer(legacy_timer))
        return (NTSTATUS)0xc0010207L;
    if (!KeClearTimer(legacy_timer) || KeReadStateTimer(legacy_timer))
        return (NTSTATUS)0xc0010208L;

    KeInitializeTimerEx(legacy_timer, 1);
    if (*(ULONG *)legacy_timer != 9)
        return (NTSTATUS)0xc0010202L;
    if (KeSetTimerEx(legacy_timer, short_due, 10, 0))
        return (NTSTATUS)0xc0010209L;
    if (KeWaitForSingleObject(legacy_timer, 0x22, 0, 0, &timeout))
        return (NTSTATUS)0xc001020aL;
    if (KeReadStateTimer(legacy_timer) != 0)
        return (NTSTATUS)0xc001020bL;
    if (KeWaitForSingleObject(legacy_timer, 0x22, 0, 0, &timeout))
        return (NTSTATUS)0xc001020cL;
    if (KeReadStateTimer(legacy_timer) != 0)
        return (NTSTATUS)0xc001020dL;
    if (!KeCancelTimer(legacy_timer))
        return (NTSTATUS)0xc001020eL;

    KeInitializeTimer(legacy_timer);
    if (KeSetTimer(legacy_timer, timeout, 0) != 0 ||
        KeCancelTimer(legacy_timer) != 1 ||
        (*(unsigned char *)legacy_timer & 0x80))
        return (NTSTATUS)0xc0010203L;
    return STATUS_SUCCESS;
}

static void SemanticDpcUnload(void *driver)
{
    (void)driver;
    ++semantic_dpc_unload_calls;
}

static void RemovedDpc(void *dpc, void *context, void *argument1,
                       void *argument2)
{
    (void)dpc;
    (void)context;
    (void)argument1;
    (void)argument2;
    semantic_dpc_error = 5;
}
static unsigned char alert_event[0x38] __attribute__((aligned(16)));
static unsigned char apc_event[0x38] __attribute__((aligned(16)));
static unsigned char kernel_apc[0x58] __attribute__((aligned(16)));
static unsigned char special_apc[0x58] __attribute__((aligned(16)));
static unsigned char user_apc[0x58] __attribute__((aligned(16)));
static unsigned char removed_apc[0x58] __attribute__((aligned(16)));
static unsigned char rundown_apc[0x58] __attribute__((aligned(16)));
static unsigned char wait_apc[0x58] __attribute__((aligned(16)));
static unsigned char wait_ready_event[0x18] __attribute__((aligned(8)));
static unsigned char wait_finished_event[0x18] __attribute__((aligned(8)));
static unsigned char wait_apc_delay_event[0x18] __attribute__((aligned(8)));
static unsigned char wait_timeout_ready[0x18] __attribute__((aligned(8)));
static void *wait_apc_thread;
static ULONG wait_apc_completed;
static unsigned long long wait_apc_finished_at;
static ULONG entry_count;
static volatile ULONG apc_kernel_called;
static volatile ULONG apc_normal_called;
static volatile ULONG special_apc_invoked;
static volatile ULONG special_apc_error;
static volatile ULONG apc_arguments_valid;
static volatile ULONG apc_rundown_called;
static void *apc_rundown_thread;
static unsigned char rundown_device[0x150] __attribute__((aligned(8)));
static unsigned char rundown_iosb[16] __attribute__((aligned(8)));
static void *rundown_irp;
static ULONG irp_rundown_called;
static unsigned char cross_irp_ready[0x18] __attribute__((aligned(8)));
static unsigned char cross_irp_submitted[0x18] __attribute__((aligned(8)));
static unsigned char cross_irp_complete[0x18] __attribute__((aligned(8)));
static unsigned char cross_irp_iosb[16] __attribute__((aligned(8)));
static volatile ULONG cross_irp_early_status;
static unsigned char *cross_irp;
static unsigned char late_irp_iosb[16] __attribute__((aligned(8)));
static unsigned char late_irp_event[0x18] __attribute__((aligned(8)));
static unsigned char *late_irp;
static unsigned char rundown_completion_ready[0x18] __attribute__((aligned(8)));
static unsigned char rundown_completion_entered[0x18] __attribute__((aligned(8)));
static unsigned char rundown_completion_release[0x18] __attribute__((aligned(8)));
static unsigned char rundown_completion_event[0x18] __attribute__((aligned(8)));
static unsigned char rundown_completion_iosb[16] __attribute__((aligned(8)));
static unsigned char *rundown_completion_irp;
static NTSTATUS rundown_completion_status;
static ULONG rundown_completion_calls;
static unsigned char close_completion_ready[0x18] __attribute__((aligned(8)));
static unsigned char close_completion_returned[0x18] __attribute__((aligned(8)));
static unsigned char close_completion_event[0x18] __attribute__((aligned(8)));
static unsigned long long close_completion_iosb[2];
static unsigned char *close_completion_irp;
static unsigned char pending_create_ready[0x18] __attribute__((aligned(8)));
static unsigned char pending_create_returned[0x18] __attribute__((aligned(8)));
static unsigned char pending_create_user_event[0x18] __attribute__((aligned(8)));
static unsigned char pending_create_file[0xd8] __attribute__((aligned(8)));
static unsigned long long pending_create_iosb[2];
static unsigned char *pending_create_irp;
static unsigned char unload_dispatch_entered[0x18] __attribute__((aligned(8)));
static unsigned char unload_dispatch_release[0x18] __attribute__((aligned(8)));
static unsigned char unload_dispatch_poll[0x18] __attribute__((aligned(8)));
static void *unload_device;
static ULONG unload_dispatch_completed;
static ULONG unload_observed_completion;
static ULONG unload_calls;
static unsigned char *unload_pending_irp;
static unsigned char *unload_completion_irp;
static ULONG unload_completion_calls;
static volatile ULONG special_apc_called;
static volatile ULONG apc_expected_special_count;
static void *apc_expected_context;
static void NormalApc(void *context, void *arg1, void *arg2);
static void *volatile force_base_relocation = &mutant;

static void KernelApc(void *apc, void **normal_routine,
                      void **normal_context, void **arg1, void **arg2)
{
    apc_kernel_called = 1;
    if (apc != kernel_apc || !normal_routine || !normal_context ||
        *normal_routine != NormalApc || *normal_context != apc_expected_context ||
        !arg1 || !arg2 || *arg1 != (void *)1 || *arg2 != (void *)2 ||
        KeGetCurrentIrql() != 1 ||
        special_apc_called != apc_expected_special_count)
        apc_arguments_valid = 0;
    else {
        apc_arguments_valid = 1;
        *arg1 = (void *)3;
        *arg2 = (void *)4;
    }
}

static void NormalApc(void *context, void *arg1, void *arg2)
{
    const long long timeout = -10000;

    apc_normal_called = context == apc_expected_context &&
                        arg1 == (void *)3 && arg2 == (void *)4 &&
                        KeGetCurrentIrql() == 0 &&
                        KeWaitForSingleObject(alert_event, 0x22, 0, 0,
                                              &timeout) == 0x102;
}

static void SemanticDpc(void *dpc, void *context, void *argument1,
                        void *argument2)
{
    ULONG call = ++semantic_dpc_calls;

    if (dpc != semantic_dpc || context != &semantic_dpc_context ||
        KeGetCurrentIrql() != 2)
        semantic_dpc_error = 1;
    if (call == 1) {
        if (argument1 != (void *)1 || argument2 != (void *)2 ||
            !KeInsertQueueDpc(removed_dpc, (void *)7, (void *)8) ||
            KeInsertQueueDpc(removed_dpc, (void *)9, (void *)10) ||
            !KeRemoveQueueDpc(removed_dpc) ||
            KeRemoveQueueDpc(removed_dpc) ||
            !KeInsertQueueDpc(dpc, (void *)3, (void *)4) ||
            KeInsertQueueDpc(dpc, (void *)5, (void *)6))
            semantic_dpc_error = 2;
        if (!*(void **)((unsigned char *)dpc + 0x38) ||
            *(void **)((unsigned char *)dpc + 0x38) == dpc ||
            !*(ULONG *)((unsigned char *)*(void **)
                        ((unsigned char *)dpc + 0x38) + 0x18))
            semantic_dpc_error = 6;
    } else if (call == 2) {
        if (argument1 != (void *)3 || argument2 != (void *)4)
            semantic_dpc_error = 3;
        KeSetEvent(dpc_event, 0, 0);
    } else {
        semantic_dpc_error = 4;
        KeSetEvent(dpc_event, 0, 0);
    }
}

static NTSTATUS test_dpc_lifecycle(void)
{
    const long long timeout = -50000000;

    for (unsigned int index = 0; index < sizeof(semantic_dpc); ++index)
        semantic_dpc[index] = 0;
    semantic_dpc_calls = 0;
    semantic_dpc_error = 0;
    for (unsigned int index = 0; index < sizeof(removed_dpc); ++index)
        removed_dpc[index] = 0;
    KeInitializeEvent(dpc_event, 0, 0);
    KeInitializeDpc(semantic_dpc, SemanticDpc, &semantic_dpc_context);
    KeInitializeDpc(removed_dpc, RemovedDpc, &semantic_dpc_context);
    if (*(ULONG *)semantic_dpc != 0x113 ||
        *(void **)(semantic_dpc + 0x18) != SemanticDpc ||
        *(void **)(semantic_dpc + 0x20) != &semantic_dpc_context ||
        *(void **)(semantic_dpc + 0x38) != NULL)
        return (NTSTATUS)0xc0010100L;
    if (!KeInsertQueueDpc(semantic_dpc, (void *)1, (void *)2))
        return (NTSTATUS)0xc0010101L;
    if (KeWaitForSingleObject(dpc_event, 0x22, 0, 0, &timeout))
        return (NTSTATUS)0xc0010102L;
    if (semantic_dpc_calls != 2)
        return (NTSTATUS)0xc0010103L;
    if (semantic_dpc_error)
        return (NTSTATUS)0xc0010104L;
    if (*(void **)(semantic_dpc + 0x38) != NULL)
        return (NTSTATUS)0xc0010105L;
    if (*(void **)(removed_dpc + 0x38) != NULL)
        return (NTSTATUS)0xc0010106L;
    return STATUS_SUCCESS;
}

static void SpecialApc(void *apc, void **normal_routine,
                       void **normal_context, void **arg1, void **arg2)
{
    ++special_apc_invoked;
    if (apc != special_apc)
        special_apc_error |= 1;
    if (*normal_routine)
        special_apc_error |= 2;
    if (*normal_context)
        special_apc_error |= 4;
    if (*arg1 != (void *)5)
        special_apc_error |= 8;
    if (*arg2 != (void *)6)
        special_apc_error |= 16;
    if (KeGetCurrentIrql() != 1)
        special_apc_error |= 32;
    if (!special_apc_error)
        ++special_apc_called;
}

static void RundownApc(void *apc)
{
    unsigned char event[0x18] __attribute__((aligned(8)));
    const long long timeout = -10000;
    const unsigned long long pattern = 0x41706352756e646fULL;
    unsigned long long recovered;
    NTSTATUS status;

    KeInitializeEvent(event, 0, 0);
    __asm__ volatile("movq %0, %%xmm6" : : "r"(pattern) : "xmm6");
    status = KeWaitForSingleObject(event, 0, 0, 0, &timeout);
    __asm__ volatile("movq %%xmm6, %0" : "=r"(recovered));
    if (apc == rundown_apc && KeGetCurrentIrql() == 0 &&
        KeGetCurrentThread() == apc_rundown_thread &&
        status == 0x102 && recovered == pattern && irp_rundown_called == 1 &&
        *(ULONG *)rundown_iosb == 0xc0000120UL)
        apc_rundown_called = 1;
}

static void RundownIrpCancel(void *device, void *packet)
{
    unsigned char *irp = packet;

    if (device == rundown_device && packet == rundown_irp &&
        KeGetCurrentThread() == apc_rundown_thread &&
        KeGetCurrentIrql() == 2 && irp[0x44] && KeAreApcsDisabled())
        ++irp_rundown_called;
    IoReleaseCancelSpinLock(irp[0x45]);
    *(ULONG *)(irp + 0x30) = 0xc0000120UL;
    IofCompleteRequest(irp, 0);
}

static NTSTATUS test_cross_thread_completion(USHORT role, void *output)
{
    const long long timeout = -50000000;
    NTSTATUS status;

    if (role == 'C') {
        status = KeWaitForSingleObject(cross_irp_ready, 0, 0, 0, &timeout);
        if (status)
            return (NTSTATUS)0xc0010012L;
        *(ULONG *)(cross_irp + 0x30) = 0;
        *(unsigned long long *)(cross_irp + 0x38) = 1;
        **(UCHAR **)(cross_irp + 0x18) = 0xc7;
        IofCompleteRequest(cross_irp, 0);
        cross_irp_early_status = *(volatile ULONG *)cross_irp_iosb;
        KeSetEvent(cross_irp_submitted, 0, 0);
        return cross_irp_early_status == 0x103 ? 0 : (NTSTATUS)0xc0010013L;
    }

    KeEnterGuardedRegion();
    *(ULONG *)cross_irp_iosb = 0x103;
    *(ULONG *)(rundown_device + 0x30) = 4;
    cross_irp = IoBuildSynchronousFsdRequest(
        3, rundown_device, output, 1, 0, cross_irp_complete, cross_irp_iosb);
    if (!cross_irp) {
        KeLeaveGuardedRegion();
        return (NTSTATUS)0xc0010014L;
    }
    cross_irp[0x43] = 1;
    *(void **)(cross_irp + 0xb8) = cross_irp + 0xd0;
    KeSetEvent(cross_irp_ready, 0, 0);
    status = KeWaitForSingleObject(cross_irp_submitted, 0, 0, 0, &timeout);
    KeLeaveGuardedRegion();
    if (status ||
        KeWaitForSingleObject(cross_irp_complete, 0, 0, 0, &timeout) ||
        *(ULONG *)cross_irp_iosb ||
        *(unsigned long long *)(cross_irp_iosb + 8) != 1)
        return (NTSTATUS)0xc0010015L;
    return 0;
}

static NTSTATUS test_disassociated_irp(USHORT role)
{
    const long long poll = 0;

    if (role == 'T') {
        KeInitializeEvent(late_irp_event, 0, 0);
        *(ULONG *)late_irp_iosb = 0x103;
        late_irp = IoBuildSynchronousFsdRequest(
            9, rundown_device, 0, 0, 0, late_irp_event, late_irp_iosb);
        if (!late_irp)
            return (NTSTATUS)0xc0010016L;
        late_irp[0x43] = 1;
        *(void **)(late_irp + 0xb8) = late_irp + 0xd0;
        return 0;
    }
    if (!late_irp || !late_irp[0x44] || *(void **)(late_irp + 0x98))
        return (NTSTATUS)0xc0010017L;
    *(ULONG *)(late_irp + 0x30) = 0;
    IofCompleteRequest(late_irp, 0);
    return *(ULONG *)late_irp_iosb == 0x103 &&
           KeWaitForSingleObject(late_irp_event, 0, 0, 0, &poll) == 0x102 ?
           0 : (NTSTATUS)0xc0010018L;
}

static NTSTATUS rundown_inflight_completion(void *device, void *irp, void *context)
{
    const long long timeout = -100000000;
    unsigned char *packet = irp;
    NTSTATUS status;

    ++rundown_completion_calls;
    rundown_completion_status = (NTSTATUS)0xc0010025L;
    if (device || irp != rundown_completion_irp || context != irp ||
        KeGetCurrentIrql() || packet[0x44] || !*(void **)(packet + 0x98)) {
        KeSetEvent(rundown_completion_entered, 0, 0);
        return 0;
    }
    KeSetEvent(rundown_completion_entered, 0, 0);
    status = KeWaitForSingleObject(rundown_completion_release, 0, 0, 0, &timeout);
    if (status)
        rundown_completion_status = (NTSTATUS)0xc0010026L;
    else if (!packet[0x44] || *(void **)(packet + 0x98))
        rundown_completion_status = (NTSTATUS)0xc0010027L;
    else
        rundown_completion_status = 0;
    return 0;
}

static NTSTATUS test_completion_during_rundown(USHORT role)
{
    const long long timeout = -50000000;
    const long long poll = 0;
    unsigned char *stack;

    if (role == 'A') {
        KeInitializeEvent(rundown_completion_ready, 0, 0);
        KeInitializeEvent(rundown_completion_entered, 0, 0);
        KeInitializeEvent(rundown_completion_release, 0, 0);
        KeInitializeEvent(rundown_completion_event, 0, 0);
        *(ULONG *)rundown_completion_iosb = STATUS_PENDING;
        rundown_completion_status = (NTSTATUS)0xc0010028L;
        rundown_completion_calls = 0;
        return 0;
    }
    if (role == 'X') {
        rundown_completion_irp = IoBuildSynchronousFsdRequest(
            9, rundown_device, 0, 0, 0, rundown_completion_event,
            rundown_completion_iosb);
        if (!rundown_completion_irp)
            return (NTSTATUS)0xc0010029L;
        stack = rundown_completion_irp + 0xd0;
        rundown_completion_irp[0x43] = 1;
        *(void **)(rundown_completion_irp + 0xb8) = stack;
        *(void **)(stack + 0x38) = rundown_inflight_completion;
        *(void **)(stack + 0x40) = rundown_completion_irp;
        stack[3] = 0xe0;
        KeSetEvent(rundown_completion_ready, 0, 0);
        return KeWaitForSingleObject(rundown_completion_entered, 0, 0, 0, &timeout);
    }
    if (role == 'Z') {
        KeSetEvent(rundown_completion_release, 0, 0);
        return 0;
    }
    if (KeWaitForSingleObject(rundown_completion_ready, 0, 0, 0, &timeout))
        return (NTSTATUS)0xc001002aL;
    *(NTSTATUS *)(rundown_completion_irp + 0x30) = 0;
    IofCompleteRequest(rundown_completion_irp, 0);
    if (rundown_completion_status)
        return rundown_completion_status;
    if (rundown_completion_calls != 1 ||
        *(ULONG *)rundown_completion_iosb != STATUS_PENDING ||
        KeWaitForSingleObject(rundown_completion_event, 0, 0, 0, &poll) != 0x102)
        return (NTSTATUS)0xc001002bL;
    return 0;
}

static NTSTATUS test_close_completion(USHORT role)
{
    const unsigned long long status_with_padding = 0x6a0539b540000039ULL;
    const unsigned long long information = 0xc13e872916da4f09ULL;
    const long long timeout = -50000000;
    const long long poll = 0;
    unsigned char *packet;
    NTSTATUS status;

    if (role == 'M') {
        KeInitializeEvent(close_completion_ready, 0, 0);
        KeInitializeEvent(close_completion_returned, 0, 0);
        KeInitializeEvent(close_completion_event, 0, 0);
        close_completion_iosb[0] = STATUS_PENDING;
        close_completion_iosb[1] = 0;
        return 0;
    }
    if (role == 'n') {
        KeEnterGuardedRegion();
        packet = IoBuildSynchronousFsdRequest(
            IRP_MJ_FLUSH_BUFFERS, rundown_device, 0, 0, 0, close_completion_event,
            close_completion_iosb);
        if (!packet) {
            KeLeaveGuardedRegion();
            return (NTSTATUS)0xc0010033L;
        }
        if (*(void **)(packet + 0x98) != KeGetCurrentThread() ||
            *(void **)(packet + 0x20) == packet + 0x20) {
            IoFreeIrp(packet);
            KeLeaveGuardedRegion();
            return (NTSTATUS)0xc0010034L;
        }
        *(ULONG *)(packet + 0x10) = IRP_SYNCHRONOUS_API | IRP_CLOSE_OPERATION;
        packet[0x43] = 1;
        *(void **)(packet + 0xb8) = packet + 0xd0;
        packet[0xd0] = IRP_MJ_CLOSE;
        close_completion_irp = packet;
        KeSetEvent(close_completion_ready, 0, 0);
        status = KeWaitForSingleObject(close_completion_returned, 0, 0, 0, &timeout);
        if (!status) {
            if (!KeAreAllApcsDisabled() ||
                close_completion_iosb[0] != status_with_padding ||
                close_completion_iosb[1] != information ||
                KeWaitForSingleObject(close_completion_event, 0, 0, 0, &poll)) {
                status = (NTSTATUS)0xc0010035L;
            } else if (*(USHORT *)packet != 6 || packet[0x43] != 3 ||
                       *(void **)(packet + 0x98) != KeGetCurrentThread() ||
                       *(void **)(packet + 0x20) == packet + 0x20) {
                status = (NTSTATUS)0xc0010036L;
            } else {
                IoFreeIrp(packet);
            }
        }
        KeLeaveGuardedRegion();
        return status;
    }

    if (KeWaitForSingleObject(close_completion_ready, 0, 0, 0, &timeout))
        return (NTSTATUS)0xc0010037L;
    packet = close_completion_irp;
    *(unsigned long long *)(packet + 0x30) = status_with_padding;
    *(unsigned long long *)(packet + 0x38) = information;
    IofCompleteRequest(packet, 0);
    status = 0;
    if (close_completion_iosb[0] != status_with_padding ||
        close_completion_iosb[1] != information ||
        KeWaitForSingleObject(close_completion_event, 0, 0, 0, &poll))
        status = (NTSTATUS)0xc0010038L;
    KeSetEvent(close_completion_returned, 0, 0);
    return status;
}

static NTSTATUS test_deferred_create_completion(void)
{
    static const struct {
        NTSTATUS status;
        unsigned long long information;
        NTSTATUS expected_status;
        UCHAR retain_auxiliary;
    } cases[] = {
        { 0, 1, 0, 0 },
        { STATUS_REPARSE, 2, STATUS_REPARSE, 0 },
        { STATUS_REPARSE, IO_REPARSE_TAG_MOUNT_POINT, STATUS_REPARSE, 1 },
        { STATUS_REPARSE, IO_REPARSE_TAG_SYMLINK, STATUS_REPARSE, 1 },
        { STATUS_REPARSE, IO_REPARSE_TAG_GLOBAL_REPARSE, STATUS_REPARSE, 1 },
        { STATUS_REPARSE, 0xa0000004UL, STATUS_IO_REPARSE_TAG_NOT_HANDLED, 0 },
        { STATUS_REPARSE, 0xa000001aUL, STATUS_IO_REPARSE_TAG_NOT_HANDLED, 0 },
    };
    const ULONG pool_tag = 0x43667244UL;
    const long long poll = 0;
    unsigned char event[0x18] __attribute__((aligned(8)));
    unsigned long long iosb[2];

    for (unsigned int index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        void *auxiliary = 0;
        unsigned char *packet;
        NTSTATUS status = 0;

        KeInitializeEvent(event, 0, 0);
        iosb[0] = 0x63ac314b00000103ULL;
        iosb[1] = 0xfa31a41fdde8b347ULL;
        if (cases[index].retain_auxiliary) {
            auxiliary = ExAllocatePoolWithTag(NON_PAGED_POOL_NX, 32, pool_tag);
            if (!auxiliary)
                return (NTSTATUS)0xc0010039L;
        }
        packet = IoBuildSynchronousFsdRequest(
            IRP_MJ_FLUSH_BUFFERS, rundown_device, 0, 0, 0, event, iosb);
        if (!packet) {
            if (auxiliary)
                ExFreePoolWithTag(auxiliary, pool_tag);
            return (NTSTATUS)0xc001003aL;
        }
        *(ULONG *)(packet + 0x10) = IRP_SYNCHRONOUS_API | IRP_CREATE_OPERATION |
                                   IRP_DEFER_IO_COMPLETION;
        *(NTSTATUS *)(packet + 0x30) = cases[index].status;
        *(unsigned long long *)(packet + 0x38) = cases[index].information;
        packet[0x43] = 1;
        *(void **)(packet + 0xa0) = auxiliary;
        *(void **)(packet + 0xb8) = packet + 0xd0;
        packet[0xd0] = IRP_MJ_CREATE;
        IofCompleteRequest(packet, 0);
        if (iosb[0] != 0x63ac314b00000103ULL || iosb[1] != 0xfa31a41fdde8b347ULL ||
            KeWaitForSingleObject(event, 0, 0, 0, &poll) != 0x102)
            return (NTSTATUS)(0xc0010040UL + index);
        if (*(NTSTATUS *)(packet + 0x30) != cases[index].expected_status ||
            *(unsigned long long *)(packet + 0x38) != cases[index].information ||
            packet[0x41] || packet[0x43] != 3 ||
            *(void **)(packet + 0xa0) != auxiliary ||
            *(void **)(packet + 0x98) != KeGetCurrentThread() ||
            *(void **)(packet + 0x20) == packet + 0x20)
            status = (NTSTATUS)(0xc0010050UL + index);
        *(void **)(packet + 0xa0) = 0;
        IoFreeIrp(packet);
        if (auxiliary)
            ExFreePoolWithTag(auxiliary, pool_tag);
        if (status)
            return status;
    }
    return 0;
}

static NTSTATUS test_pending_create_completion(USHORT role)
{
    const unsigned long long iosb_status = 0x52a4a47b00000103ULL;
    const unsigned long long iosb_information = 0x8968d1d390692ea1ULL;
    const ULONG pool_tag = 0x43707249UL;
    const long long timeout = -50000000;
    const long long poll = 0;
    unsigned char *file_event = pending_create_file + 0x98;
    NTSTATUS *file_status = (NTSTATUS *)(pending_create_file + 0x38);
    unsigned char *packet;
    void *auxiliary;
    NTSTATUS status;

    if (role == 'J') {
        KeInitializeEvent(pending_create_ready, 0, 0);
        KeInitializeEvent(pending_create_returned, 0, 0);
        KeInitializeEvent(pending_create_user_event, 0, 0);
        KeInitializeEvent(file_event, 0, 0);
        *file_status = STATUS_PENDING;
        pending_create_iosb[0] = iosb_status;
        pending_create_iosb[1] = iosb_information;
        return 0;
    }
    if (role == 'Q') {
        auxiliary = ExAllocatePoolWithTag(NON_PAGED_POOL_NX, 32, pool_tag);
        if (!auxiliary)
            return (NTSTATUS)0xc0010060L;
        KeEnterGuardedRegion();
        packet = IoBuildSynchronousFsdRequest(
            IRP_MJ_FLUSH_BUFFERS, rundown_device, 0, 0, 0,
            pending_create_user_event, pending_create_iosb);
        if (!packet) {
            KeLeaveGuardedRegion();
            ExFreePoolWithTag(auxiliary, pool_tag);
            return (NTSTATUS)0xc0010061L;
        }
        if (*(void **)(packet + 0x98) != KeGetCurrentThread() ||
            *(void **)(packet + 0x20) == packet + 0x20) {
            IoFreeIrp(packet);
            KeLeaveGuardedRegion();
            ExFreePoolWithTag(auxiliary, pool_tag);
            return (NTSTATUS)0xc0010062L;
        }
        *(ULONG *)(packet + 0x10) = IRP_SYNCHRONOUS_API | IRP_CREATE_OPERATION |
                                   IRP_DEFER_IO_COMPLETION;
        packet[0x43] = 1;
        *(void **)(packet + 0xa0) = auxiliary;
        *(void **)(packet + 0xb8) = packet + 0xd0;
        *(void **)(packet + 0xc0) = pending_create_file;
        packet[0xd0] = IRP_MJ_CREATE;
        IoMarkIrpPending(packet);
        pending_create_irp = packet;
        KeSetEvent(pending_create_ready, 0, 0);
        status = KeWaitForSingleObject(pending_create_returned, 0, 0, 0, &timeout);
        KeLeaveGuardedRegion();
        if (status)
            return (NTSTATUS)0xc0010063L;
        if (KeWaitForSingleObject(file_event, 0, 0, 0, &timeout) ||
            *file_status != STATUS_REPARSE)
            return (NTSTATUS)0xc0010064L;
        if (pending_create_iosb[0] != iosb_status ||
            pending_create_iosb[1] != iosb_information ||
            KeWaitForSingleObject(pending_create_user_event, 0, 0, 0, &poll) != 0x102 ||
            *(USHORT *)packet != 6 || !packet[0x41] || packet[0x43] != 3 ||
            *(NTSTATUS *)(packet + 0x30) != STATUS_REPARSE ||
            *(unsigned long long *)(packet + 0x38) != IO_REPARSE_TAG_MOUNT_POINT ||
            *(void **)(packet + 0xa0) != auxiliary)
            return (NTSTATUS)0xc0010065L;
        *(void **)(packet + 0xa0) = 0;
        ExFreePoolWithTag(auxiliary, pool_tag);
        IoFreeIrp(packet);
        return 0;
    }

    if (KeWaitForSingleObject(pending_create_ready, 0, 0, 0, &timeout))
        return (NTSTATUS)0xc0010066L;
    packet = pending_create_irp;
    *(NTSTATUS *)(packet + 0x30) = STATUS_REPARSE;
    *(unsigned long long *)(packet + 0x38) = IO_REPARSE_TAG_MOUNT_POINT;
    IofCompleteRequest(packet, 0);
    status = 0;
    if (*file_status != STATUS_PENDING ||
        KeWaitForSingleObject(file_event, 0, 0, 0, &poll) != 0x102 ||
        pending_create_iosb[0] != iosb_status || pending_create_iosb[1] != iosb_information ||
        KeWaitForSingleObject(pending_create_user_event, 0, 0, 0, &poll) != 0x102)
        status = (NTSTATUS)0xc0010067L;
    KeSetEvent(pending_create_returned, 0, 0);
    return status;
}

static struct paging_completion_case {
    unsigned long long iosb[2];
    unsigned char event[0x18];
    unsigned char *irp;
    unsigned char *mdl;
} paging_cases[2];
static unsigned char paging_ready[0x18] __attribute__((aligned(8)));
static unsigned char paging_completed[0x18] __attribute__((aligned(8)));
static unsigned char paging_source[2][32] = {{0x12}, {0x34}};
static void *paging_device;

static NTSTATUS paging_test_dispatch(void *device, void *irp)
{
    if (device != paging_device)
        return (NTSTATUS)0xc0010070L;
    IoMarkIrpPending(irp);
    return STATUS_PENDING;
}

static NTSTATUS test_paging_completion(void *driver, USHORT role)
{
    static const ULONG flags[] = {0x43, 0x403};
    const unsigned long long iosb_status = 0x8be4c79d40000053ULL;
    const unsigned long long iosb_information = 0x55fc8312791a338eULL;
    const long long timeout = -50000000;
    const long long poll = 0;
    NTSTATUS status;

    if (role == 'a') {
        KeInitializeEvent(paging_ready, 0, 0);
        KeInitializeEvent(paging_completed, 0, 0);
        status = IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &paging_device);
        if (status)
            return status;
        ((NTSTATUS (**)(void *, void *))((unsigned char *)driver + 0x70))[IRP_MJ_READ] =
            paging_test_dispatch;
        return 0;
    }
    if (role == 'b') {
        KeEnterGuardedRegion();
        for (unsigned int index = 0; index < 2; ++index) {
            struct paging_completion_case *test_case = &paging_cases[index];
            unsigned char *packet;
            unsigned char *stack;

            KeInitializeEvent(test_case->event, 0, 0);
            test_case->iosb[0] = STATUS_PENDING;
            test_case->iosb[1] = 0;
            test_case->mdl = IoAllocateMdl(paging_source[index], 32, 0, 0, 0);
            if (!test_case->mdl) {
                KeLeaveGuardedRegion();
                return (NTSTATUS)0xc0010071L;
            }
            MmProbeAndLockPages(test_case->mdl, 0, 1);
            packet = IoBuildSynchronousFsdRequest(IRP_MJ_FLUSH_BUFFERS,
                paging_device, 0, 0, 0, test_case->event, test_case->iosb);
            if (!packet) {
                MmUnlockPages(test_case->mdl);
                IoFreeMdl(test_case->mdl);
                KeLeaveGuardedRegion();
                return (NTSTATUS)0xc0010072L;
            }
            *(void **)(packet + 0x08) = test_case->mdl;
            *(ULONG *)(packet + 0x10) = flags[index];
            stack = *(unsigned char **)(packet + 0xb8) - 0x48;
            stack[0] = IRP_MJ_READ;
            *(ULONG *)(stack + 8) = 32;
            test_case->irp = packet;
            if (IoCallDriver(paging_device, packet) != STATUS_PENDING) {
                KeLeaveGuardedRegion();
                return (NTSTATUS)0xc0010073L;
            }
        }
        KeSetEvent(paging_ready, 0, 0);
        status = KeWaitForSingleObject(paging_completed, 0, 0, 0, &timeout);
        if (!status && !KeAreAllApcsDisabled())
            status = (NTSTATUS)0xc0010074L;
        KeLeaveGuardedRegion();
        if (status)
            return status;
        for (unsigned int index = 0; index < 2; ++index) {
            struct paging_completion_case *test_case = &paging_cases[index];
            volatile UCHAR *mapping = MmGetSystemAddressForMdlSafe(test_case->mdl, 0);

            if (!mapping || mapping[0] != paging_source[index][0] ||
                !(*(USHORT *)(test_case->mdl + 0x0a) & MDL_PAGES_LOCKED))
                return (NTSTATUS)(0xc0010075UL + index);
            mapping[1] = 0xa5;
            if (paging_source[index][1] != 0xa5)
                return (NTSTATUS)(0xc0010077UL + index);
            MmUnlockPages(test_case->mdl);
            if (*(USHORT *)(test_case->mdl + 0x0a) & MDL_PAGES_LOCKED)
                return (NTSTATUS)(0xc0010079UL + index);
            IoFreeMdl(test_case->mdl);
        }
        return 0;
    }
    status = KeWaitForSingleObject(paging_ready, 0, 0, 0, &timeout);
    if (status || role == 'c')
        return status;

    struct paging_completion_case *test_case = &paging_cases[role == 'e'];
    unsigned char *packet = test_case->irp;

    test_case->irp = 0;
    *(unsigned long long *)(packet + 0x30) = iosb_status;
    *(unsigned long long *)(packet + 0x38) = iosb_information;
    IofCompleteRequest(packet, 0);
    if (test_case->iosb[0] != iosb_status || test_case->iosb[1] != iosb_information ||
        KeWaitForSingleObject(test_case->event, 0, 0, 0, &poll))
        status = (NTSTATUS)0xc001007bL;
    if (role == 'e')
        KeSetEvent(paging_completed, 0, 0);
    return status;
}

static struct async_paging_case {
    unsigned long long iosb[2];
    unsigned char *irp;
    unsigned char *mdl;
    ULONG calls;
    UCHAR valid;
} async_paging_cases[3];
static const unsigned long long async_paging_status[] = {
    0x40380053c0000001ULL, 0x64c383d3c0000001ULL, 0xc36a49dc80000005ULL,
};
static const unsigned long long async_paging_information = 0x892580d676cc9d8aULL;
static unsigned char async_paging_ready[0x18] __attribute__((aligned(8)));
static unsigned char async_paging_completed[0x18] __attribute__((aligned(8)));
static unsigned char async_paging_user_event[0x18] __attribute__((aligned(8)));
static unsigned char async_paging_buffer[3][32] = {{0xd1}, {0xe2}, {0xf3}};
static void *async_paging_thread;
static ULONG async_paging_invalid_calls;

static void async_paging_callback(void *context, void *iosb, void *reserved)
{
    for (unsigned int index = 0; index < 3; ++index) {
        struct async_paging_case *test_case = &async_paging_cases[index];

        if (iosb != test_case->iosb)
            continue;
        ++test_case->calls;
        test_case->valid = context == test_case && KeGetCurrentIrql() == 1 &&
            KeGetCurrentThread() == async_paging_thread && !reserved &&
            test_case->iosb[0] == async_paging_status[index] &&
            test_case->iosb[1] == async_paging_information;
        return;
    }
    ++async_paging_invalid_calls;
}

static NTSTATUS test_async_paging_completion(void *driver, USHORT role)
{
    const long long timeout = -50000000;
    const long long poll = 0;
    NTSTATUS status;

    if (role == 'f') {
        KeInitializeEvent(async_paging_ready, 0, 0);
        KeInitializeEvent(async_paging_completed, 0, 0);
        KeInitializeEvent(async_paging_user_event, 0, 0);
        async_paging_invalid_calls = 0;
        status = IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &paging_device);
        if (status)
            return status;
        ((NTSTATUS (**)(void *, void *))((unsigned char *)driver + 0x70))[IRP_MJ_WRITE] =
            paging_test_dispatch;
        return 0;
    }
    if (role == 'g') {
        KeEnterGuardedRegion();
        async_paging_thread = KeGetCurrentThread();
        for (unsigned int index = 0; index < 3; ++index) {
            struct async_paging_case *test_case = &async_paging_cases[index];
            unsigned char *packet;
            unsigned char *stack;

            test_case->iosb[0] = STATUS_PENDING;
            test_case->iosb[1] = 0;
            test_case->calls = 0;
            test_case->valid = 0;
            test_case->mdl = IoAllocateMdl(async_paging_buffer[index], 32, 0, 0, 0);
            if (!test_case->mdl) {
                KeLeaveGuardedRegion();
                return (NTSTATUS)0xc0010080L;
            }
            MmProbeAndLockPages(test_case->mdl, 0, 1);
            packet = IoBuildSynchronousFsdRequest(IRP_MJ_FLUSH_BUFFERS,
                paging_device, 0, 0, 0, async_paging_user_event, test_case->iosb);
            if (!packet) {
                MmUnlockPages(test_case->mdl);
                IoFreeMdl(test_case->mdl);
                KeLeaveGuardedRegion();
                return (NTSTATUS)0xc0010081L;
            }
            *(void **)(packet + 0x08) = test_case->mdl;
            *(ULONG *)(packet + 0x10) = 3;
            *(void **)(packet + 0x58) = async_paging_callback;
            *(void **)(packet + 0x60) = test_case;
            stack = *(unsigned char **)(packet + 0xb8) - 0x48;
            stack[0] = IRP_MJ_WRITE;
            *(ULONG *)(stack + 8) = 32;
            test_case->irp = packet;
            if (index) {
                packet[0x43] = 1;
                *(void **)(packet + 0xb8) = stack;
            } else if (IoCallDriver(paging_device, packet) != STATUS_PENDING) {
                KeLeaveGuardedRegion();
                return (NTSTATUS)0xc0010082L;
            }
        }
        KeSetEvent(async_paging_ready, 0, 0);
        status = KeWaitForSingleObject(async_paging_completed, 0, 0, 0, &timeout);
        KeLeaveGuardedRegion();
        if (status)
            return status;
        for (unsigned int index = 0; index < 3; ++index) {
            struct async_paging_case *test_case = &async_paging_cases[index];
            volatile UCHAR *mapping = MmGetSystemAddressForMdlSafe(test_case->mdl, 0);

            if (!mapping || mapping[0] != async_paging_buffer[index][0] ||
                !(*(USHORT *)(test_case->mdl + 0x0a) & MDL_PAGES_LOCKED))
                return (NTSTATUS)(0xc0010083UL + index);
            mapping[1] = 0xc8;
            if (async_paging_buffer[index][1] != 0xc8)
                return (NTSTATUS)(0xc0010086UL + index);
            MmUnlockPages(test_case->mdl);
            IoFreeMdl(test_case->mdl);
            if (index == 1) {
                if (test_case->calls || test_case->iosb[0] != STATUS_PENDING ||
                    test_case->iosb[1])
                    return (NTSTATUS)0xc0010089L;
            } else if (test_case->calls != 1 || !test_case->valid) {
                return (NTSTATUS)(0xc001008aUL + index);
            }
        }
        return !async_paging_invalid_calls &&
            KeWaitForSingleObject(async_paging_user_event, 0, 0, 0, &poll) == 0x102 ?
            0 : (NTSTATUS)0xc001008dL;
    }

    status = KeWaitForSingleObject(async_paging_ready, 0, 0, 0, &timeout);
    if (status || role == 'h')
        return status;
    for (unsigned int index = 0; index < 3; ++index) {
        struct async_paging_case *test_case = &async_paging_cases[index];
        unsigned char *packet = test_case->irp;

        test_case->irp = 0;
        *(unsigned long long *)(packet + 0x30) = async_paging_status[index];
        *(unsigned long long *)(packet + 0x38) = async_paging_information;
        IofCompleteRequest(packet, 0);
        if (test_case->calls || test_case->iosb[0] != STATUS_PENDING || test_case->iosb[1])
            status = (NTSTATUS)(0xc0010090UL + index);
    }
    KeSetEvent(async_paging_completed, 0, 0);
    return status;
}

static NTSTATUS unload_test_dispatch(void *device, void *irp)
{
    unsigned char *stack = *(unsigned char **)((unsigned char *)irp + 0xb8);
    UCHAR major = *stack;
    NTSTATUS status = 0;

    if (device != unload_device)
        return (NTSTATUS)0xc0010019L;
    if (major == IRP_MJ_DEVICE_CONTROL) {
        IoMarkIrpPending(irp);
        unload_pending_irp = irp;
        return STATUS_PENDING;
    }
    if (major == IRP_MJ_READ) {
        const long long timeout = -50000000;

        KeSetEvent(unload_dispatch_entered, 0, 0);
        status = KeWaitForSingleObject(unload_dispatch_release, 0, 0, 0, &timeout);
    }
    *(NTSTATUS *)((unsigned char *)irp + 0x30) = status;
    IofCompleteRequest(irp, 0);
    if (major == IRP_MJ_READ)
        __atomic_store_n(&unload_dispatch_completed, status == 0, __ATOMIC_RELEASE);
    return status;
}

static void unload_test_driver(void *driver)
{
    (void)driver;
    ++unload_calls;
    unload_observed_completion =
        __atomic_load_n(&unload_dispatch_completed, __ATOMIC_ACQUIRE);
    IoDeleteDevice(unload_device);
}

static NTSTATUS unload_completion_callback(void *device, void *irp, void *context)
{
    (void)device;
    (void)irp;
    (void)context;
    ++unload_completion_calls;
    return 0;
}

static NTSTATUS issue_unload_test_irp(UCHAR major)
{
    unsigned char *packet = IoAllocateIrp(1, 0);
    unsigned char *stack;
    NTSTATUS status;

    if (!packet)
        return (NTSTATUS)0xc000009aL;
    stack = *(unsigned char **)(packet + 0xb8);
    stack[-0x48] = major;
    status = IoCallDriver(unload_device, packet);
    if (!status && packet[0x43] != 3)
        status = (NTSTATUS)0xc001001eL;
    else if (status == STATUS_DELETE_PENDING &&
        (packet[0x43] != 2 || *(unsigned char **)(packet + 0xb8) != stack ||
         *(void **)(stack - 0x48 + 0x28)))
        status = (NTSTATUS)0xc001001aL;
    if (status != STATUS_PENDING)
        IoFreeIrp(packet);
    return status;
}

static NTSTATUS test_unload_dispatch(void *driver, USHORT role)
{
    const long long timeout = -20000000;
    const long long poll = -10000;
    unsigned long long frequency;
    unsigned long long begin;
    NTSTATUS status;

    if (role == 'B') {
        unsigned char *body = driver;

        unload_dispatch_completed = 0;
        unload_observed_completion = 0;
        unload_calls = 0;
        unload_pending_irp = 0;
        unload_completion_irp = 0;
        unload_completion_calls = 0;
        KeInitializeEvent(unload_dispatch_entered, 0, 0);
        KeInitializeEvent(unload_dispatch_release, 0, 0);
        KeInitializeEvent(unload_dispatch_poll, 0, 0);
        status = IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &unload_device);
        if (status)
            return status;
        *(void (**)(void *))(body + 0x68) = unload_test_driver;
        ((NTSTATUS (**)(void *, void *))(body + 0x70))[IRP_MJ_READ] =
            unload_test_dispatch;
        ((NTSTATUS (**)(void *, void *))(body + 0x70))[IRP_MJ_WRITE] =
            unload_test_dispatch;
        ((NTSTATUS (**)(void *, void *))(body + 0x70))[IRP_MJ_DEVICE_CONTROL] =
            unload_test_dispatch;
        return 0;
    }
    if (role == 'j')
        return issue_unload_test_irp(IRP_MJ_READ);
    if (role == 'D')
        return issue_unload_test_irp(IRP_MJ_READ);
    if (role == 'G') {
        status = KeWaitForSingleObject(unload_dispatch_entered, 0, 0, 0, &timeout);
        if (status)
            return (NTSTATUS)0xc001001bL;
        return issue_unload_test_irp(IRP_MJ_WRITE);
    }
    if (role == 'V')
        return unload_calls == 1 && unload_observed_completion ?
               0 : (NTSTATUS)0xc001001cL;
    if (role == 'P')
        return issue_unload_test_irp(IRP_MJ_DEVICE_CONTROL) == STATUS_PENDING ?
               0 : (NTSTATUS)0xc001001fL;
    if (role == 'F') {
        unsigned char *packet = IoAllocateIrp(1, 0);

        if (!packet)
            return (NTSTATUS)0xc000009aL;
        status = IoSetCompletionRoutineEx(unload_device, packet,
                                          unload_completion_callback, 0, 1, 1, 1);
        if (status) {
            IoFreeIrp(packet);
            return status;
        }
        unload_completion_irp = packet;
        return 0;
    }
    if (role == 'H') {
        unsigned char *packet = unload_completion_irp;

        if (!packet || unload_calls || unload_completion_calls ||
            packet[0x43] != 2 || *(void **)(packet + 0xd0 + 0x28))
            return (NTSTATUS)0xc0010023L;
        unload_completion_irp = 0;
        IoFreeIrp(packet);
        if (unload_completion_calls)
            return (NTSTATUS)0xc0010024L;
        status = issue_unload_test_irp(IRP_MJ_WRITE);
        __atomic_store_n(&unload_dispatch_completed, status == 0, __ATOMIC_RELEASE);
        return status;
    }
    if (role == 'K') {
        unsigned char *packet = unload_pending_irp;

        if (!packet)
            return (NTSTATUS)0xc0010020L;
        status = unload_calls ? (NTSTATUS)0xc0010021L :
                               issue_unload_test_irp(IRP_MJ_WRITE);
        unload_pending_irp = 0;
        *(NTSTATUS *)(packet + 0x30) = 0;
        IofCompleteRequest(packet, 0);
        if (!status && (packet[0x43] != 3 || !packet[0x41]))
            status = (NTSTATUS)0xc0010022L;
        IoFreeIrp(packet);
        __atomic_store_n(&unload_dispatch_completed, status == 0, __ATOMIC_RELEASE);
        return status;
    }

    begin = KeQueryPerformanceCounter(&frequency);
    do {
        status = issue_unload_test_irp(IRP_MJ_WRITE);
        if (status)
            break;
        KeWaitForSingleObject(unload_dispatch_poll, 0, 0, 0, &poll);
    } while (KeQueryPerformanceCounter(0) - begin < 2 * frequency);
    KeSetEvent(unload_dispatch_release, 0, 0);
    if (status == STATUS_DELETE_PENDING)
        return 0;
    return status ? status : (NTSTATUS)0xc001001dL;
}

static void WaitKernelApc(void *apc, void **normal_routine,
                          void **normal_context, void **arg1, void **arg2)
{
    (void)apc;
    (void)normal_routine;
    (void)normal_context;
    (void)arg2;
    if (KeGetCurrentIrql() == 1)
        *arg1 = (void *)1;
}

static void WaitNormalApc(void *context, void *arg1, void *arg2)
{
    const long long delay = context ? -6500000 : -10000;

    (void)arg2;
    wait_apc_completed = arg1 == (void *)1 && KeGetCurrentIrql() == 0 &&
        KeWaitForSingleObject(wait_apc_delay_event, 0, 0, 0, &delay) == 0x102;
    if (context)
        wait_apc_finished_at = KeQueryPerformanceCounter(0);
    else
        KeSetEvent(wait_finished_event, 0, 0);
}

static NTSTATUS test_apc_during_wait(USHORT role)
{
    const long long timeout = -20000000;
    const long long delay = -200000;

    if (role == 'W') {
        const long long apc_timeout = -5000000;
        unsigned long long frequency;
        unsigned long long now;

        wait_apc_thread = KeGetCurrentThread();
        KeInitializeEvent(wait_finished_event, 0, 0);
        KeInitializeEvent(wait_apc_delay_event, 0, 0);
        KeSetEvent(wait_ready_event, 0, 0);
        if (KeWaitForSingleObject(wait_finished_event, 0, 0, 0, &timeout) ||
            !wait_apc_completed)
            return (NTSTATUS)0xc0010007L;
        KeClearEvent(wait_finished_event);
        wait_apc_completed = 0;
        KeSetEvent(wait_timeout_ready, 0, 0);
        if (KeWaitForSingleObject(wait_finished_event, 0, 0, 0, &apc_timeout)
                != 0x102 || !wait_apc_completed)
            return (NTSTATUS)0xc001000aL;
        now = KeQueryPerformanceCounter(&frequency);
        if (!frequency || now - wait_apc_finished_at >= frequency / 4)
            return (NTSTATUS)0xc001000bL;
    } else {
        if (KeWaitForSingleObject(wait_ready_event, 0, 0, 0, &timeout) ||
            KeWaitForSingleObject(wait_apc_delay_event, 0, 0, 0, &delay) != 0x102)
            return (NTSTATUS)0xc0010008L;
        KeInitializeApc(wait_apc, wait_apc_thread, 0, WaitKernelApc, 0,
                        WaitNormalApc, 0, 0);
        if (!KeInsertQueueApc(wait_apc, 0, 0, 0))
            return (NTSTATUS)0xc0010009L;
        if (KeWaitForSingleObject(wait_timeout_ready, 0, 0, 0, &timeout) ||
            KeWaitForSingleObject(wait_apc_delay_event, 0, 0, 0, &delay) != 0x102)
            return (NTSTATUS)0xc001000cL;
        KeInitializeApc(wait_apc, wait_apc_thread, 0, WaitKernelApc, 0,
                        WaitNormalApc, 0, (void *)1);
        if (!KeInsertQueueApc(wait_apc, 0, 0, 0))
            return (NTSTATUS)0xc001000dL;
    }
    return 0;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    NTSTATUS status;
    UCHAR initial_irql = KeGetCurrentIrql();

    for (unsigned level = initial_irql; level <= 15; ++level) {
        unsigned long long hardware_irql;
        UCHAR previous = KfRaiseIrql((UCHAR)level);
        UCHAR repeated = KfRaiseIrql((UCHAR)level);

        __asm__ volatile("mov %%cr8, %0" : "=r"(hardware_irql));
        UCHAR observed = KeGetCurrentIrql();
        KeLowerIrql(previous);
        if (previous != initial_irql || repeated != level ||
            observed != level || hardware_irql != level ||
            KeGetCurrentIrql() != initial_irql)
            return (NTSTATUS)0xc0010090L;
    }

    if (registry_path && registry_path->length == 5 * sizeof(USHORT) &&
        registry_path->buffer[0] == 'I') {
        unsigned long long output = 0;

        for (unsigned int index = 0; index < 4; ++index)
            output |= (unsigned long long)registry_path->buffer[index + 1] <<
                      (16 * index);
        return test_cross_thread_completion('I', (void *)output);
    }
    if (registry_path && registry_path->length == sizeof(USHORT)) {
        USHORT role = registry_path->buffer[0];

        if (role == 'N') {
            const ULONG tag = 0x746e4957U;
            UCHAR *block = ExAllocatePoolWithTag(0x200, 64, tag);
            UCHAR old_irql;

            if (!block)
                return (NTSTATUS)0xc000009aL;
            KeRaiseIrql(2, &old_irql);
            ExFreePoolWithTag(block + 16, tag);
            KeLowerIrql(old_irql);
            ExFreePoolWithTag(block, tag);
            return (NTSTATUS)0xc0010068L;
        }
        if (role == 'D') {
            semantic_dpc_unload_calls = 0;
            *(void (**)(void *))((unsigned char *)driver_object + 0x68) =
                SemanticDpcUnload;
            NTSTATUS dpc_status = test_dpc_lifecycle();
            NTSTATUS processor_status;

            if (dpc_status)
                return dpc_status;
            processor_status = test_processor_change_callback();
            return processor_status ? processor_status :
                                      test_legacy_timer_lifecycle();
        }
        if (role == 'C')
            return test_cross_thread_completion(role, 0);
        if (role == 'T' || role == 'L')
            return test_disassociated_irp(role);
        if (role == 'A' || role == 'X' || role == 'Y' || role == 'Z')
            return test_completion_during_rundown(role);
        if (role == 'M' || role == 'n' || role == 'O')
            return test_close_completion(role);
        if (role == 'E')
            return test_deferred_create_completion();
        if (role == 'J' || role == 'Q' || role == 'U')
            return test_pending_create_completion(role);
        if (role >= 'a' && role <= 'e')
            return test_paging_completion(driver_object, role);
        if (role >= 'f' && role <= 'i')
            return test_async_paging_completion(driver_object, role);
        if (role == 'B' || role == 'D' || role == 'j' || role == 'G' || role == 'R' ||
            role == 'V' || role == 'P' || role == 'K' || role == 'F' || role == 'H')
            return test_unload_dispatch(driver_object, role);
        return test_apc_during_wait(role);
    }
    if (force_base_relocation != &mutant)
        return (NTSTATUS)0xc0000010;
    if (entry_count++ == 0) {
        void *objects[] = { notification_event };

        status = test_dpc_lifecycle();
        if (status)
            return status;
        status = test_legacy_timer_lifecycle();
        if (status)
            return status;
        KeInitializeEvent(notification_event, 0, 0);
        if (KeSetEvent(notification_event, 0, 1) != 0 ||
            KeWaitForSingleObject(notification_event, 0x22, 0, 0, 0) != 0 ||
            KeClearEvent(notification_event) != 1)
            return (NTSTATUS)0xc0000011;
        if (KeSetEvent(notification_event, 0, 1) != 0 ||
            KeWaitForMultipleObjects(1, objects, 0, 0x22, 0, 0, 0, 0) != 0 ||
            KeClearEvent(notification_event) != 1)
            return (NTSTATUS)0xc0010091L;
        KeInitializeMutex(mutant, 0);
        if (mutant[0x31] != 1)
            return (NTSTATUS)0xc0000012;
        status = KeWaitForSingleObject(mutant, 0x22, 0, 0, 0);
        if (!KeAreApcsDisabled())
            return (NTSTATUS)0xc0000017;
        apc_rundown_thread = KeGetCurrentThread();
        rundown_device[0x4c] = 1;
        rundown_irp = IoBuildSynchronousFsdRequest(
            9, rundown_device, 0, 0, 0, 0, rundown_iosb);
        if (!rundown_irp)
            return (NTSTATUS)0xc0010010L;
        if (*(void **)((unsigned char *)rundown_irp + 0x98) !=
            apc_rundown_thread)
            return (NTSTATUS)0xc0010020L;
        if (*(void **)((unsigned char *)rundown_irp + 0x20) ==
            (unsigned char *)rundown_irp + 0x20)
            return (NTSTATUS)0xc0010021L;
        *((unsigned char *)rundown_irp + 0x43) = 1;
        *(void **)((unsigned char *)rundown_irp + 0xb8) =
            (unsigned char *)rundown_irp + 0xd0;
        *(void **)((unsigned char *)rundown_irp + 0xd0 + 0x28) = rundown_device;
        if (IoSetCancelRoutine(rundown_irp, RundownIrpCancel))
            return (NTSTATUS)0xc0010011L;
        KeInitializeApc(rundown_apc, apc_rundown_thread, 0, KernelApc,
                        RundownApc, NormalApc, 1, 0);
        if (!KeInsertQueueApc(rundown_apc, 0, 0, 0))
            return (NTSTATUS)0xc0000015;
        return status;
    }
    if (!apc_rundown_called)
        return (NTSTATUS)0xc0000016;
    KeInitializeEvent(cross_irp_ready, 0, 0);
    KeInitializeEvent(cross_irp_submitted, 0, 0);
    KeInitializeEvent(cross_irp_complete, 0, 0);
    KeInitializeEvent(wait_ready_event, 0, 0);
    KeInitializeEvent(wait_timeout_ready, 0, 0);
    KeInitializeEvent(alert_event, 0, 0);
    KeInitializeEvent(apc_event, 0, 1);
    special_apc_called = 0;
    special_apc_invoked = 0;
    special_apc_error = 0;
    KeEnterGuardedRegion();
    if (!KeAreApcsDisabled() || !KeAreAllApcsDisabled())
        return (NTSTATUS)0xc0010003L;
    KeLeaveGuardedRegion();
    if (KeAreApcsDisabled() || KeAreAllApcsDisabled())
        return (NTSTATUS)0xc0010004L;
    KeEnterCriticalRegion();
    if (!KeAreApcsDisabled() || KeAreAllApcsDisabled())
        return (NTSTATUS)0xc0000018;
    KeEnterGuardedRegion();
    if (!KeAreAllApcsDisabled())
        return (NTSTATUS)0xc0000019;
    KeInitializeApc(special_apc, KeGetCurrentThread(), 0, SpecialApc, 0,
                    0, 0, 0);
    if (!KeInsertQueueApc(special_apc, (void *)5, (void *)6, 0) ||
        KeWaitForSingleObject(apc_event, 0x22, 0, 0, 0) ||
        special_apc_called)
        return (NTSTATUS)0xc0010001L;
    KeLeaveGuardedRegion();
    if (KeAreAllApcsDisabled())
        return (NTSTATUS)0xc0010023L;
    if (!special_apc_called)
        return (NTSTATUS)(0xc0010100L | (special_apc_invoked << 8) |
                          special_apc_error);
    KeInitializeApc(kernel_apc, KeGetCurrentThread(), 0, KernelApc, 0,
                    NormalApc, 0, (void *)0x1234);
    apc_expected_context = (void *)0x1234;
    apc_expected_special_count = 1;
    if (!KeInsertQueueApc(kernel_apc, (void *)1, (void *)2, 0) ||
        KeInsertQueueApc(kernel_apc, 0, 0, 0) ||
        KeWaitForSingleObject(apc_event, 0x22, 0, 0, 0) != 0 ||
        apc_kernel_called || apc_normal_called ||
        KeAreAllApcsDisabled() || !KeAreApcsDisabled())
        return (NTSTATUS)0xc000001b;
    KeLeaveCriticalRegion();
    if (KeAreApcsDisabled() || !apc_kernel_called || !apc_normal_called ||
        !apc_arguments_valid ||
        KeRemoveQueueApc(kernel_apc))
        return (NTSTATUS)0xc0000013;
    KeInitializeApc(removed_apc, KeGetCurrentThread(), 0, KernelApc, 0,
                    NormalApc, 0, apc_expected_context);
    if (!KeInsertQueueApc(removed_apc, (void *)1, (void *)2, 0) ||
        !KeRemoveQueueApc(removed_apc) || KeRemoveQueueApc(removed_apc) ||
        KeWaitForSingleObject(apc_event, 0x22, 0, 0, 0) != 0 ||
        apc_kernel_called != 1 || apc_normal_called != 1)
        return (NTSTATUS)0xc0000014;
    KeInitializeApc(user_apc, KeGetCurrentThread(), 0, KernelApc, 0,
                    NormalApc, 1, apc_expected_context);
    if (!KeInsertQueueApc(user_apc, (void *)1, (void *)2, 0) ||
        KeWaitForSingleObject(apc_event, 0x22, 0, 0, 0) ||
        !KeRemoveQueueApc(user_apc) || !apc_arguments_valid)
        return (NTSTATUS)0xc0010002L;
    KeEnterGuardedRegion();
    apc_expected_special_count = 2;
    apc_arguments_valid = 0;
    apc_normal_called = 0;
    if (!KeInsertQueueApc(kernel_apc, (void *)1, (void *)2, 0) ||
        !KeInsertQueueApc(special_apc, (void *)5, (void *)6, 0))
        return (NTSTATUS)0xc0010005L;
    KeLeaveGuardedRegion();
    if (special_apc_called != 2 || !apc_arguments_valid || !apc_normal_called)
        return (NTSTATUS)0xc0010006L;
    {
        UCHAR old_irql;
        UCHAR queued;

        KeRaiseIrql(2, &old_irql);
        queued = KeInsertQueueApc(special_apc, (void *)5, (void *)6, 0);
        KeLowerIrql(1);
        if (!queued || old_irql || special_apc_called != 2 ||
            KeGetCurrentIrql() != 1) {
            KeLowerIrql(old_irql);
            return (NTSTATUS)0xc0010007L;
        }
        KeLowerIrql(old_irql);
        if (special_apc_called != 3 || KeGetCurrentIrql())
            return (NTSTATUS)0xc0010008L;

        KeEnterGuardedRegion();
        KeRaiseIrql(1, &old_irql);
        queued = KeInsertQueueApc(special_apc, (void *)5, (void *)6, 0);
        KeLowerIrql(old_irql);
        if (!queued || special_apc_called != 3) {
            KeLeaveGuardedRegion();
            return (NTSTATUS)0xc0010009L;
        }
        KeLeaveGuardedRegion();
        if (special_apc_called != 4)
            return (NTSTATUS)0xc001000aL;
    }
    if (!KeGetCurrentThread() || KeTestAlertThread(1) ||
        KeTestAlertThread(0) ||
        KeAlertThread(KeGetCurrentThread(), 1) ||
        KeWaitForSingleObject(alert_event, 0x22, 1, 1, 0) != 0x101 ||
        KeTestAlertThread(1))
        return (NTSTATUS)0xc0000003;
    status = KeWaitForSingleObject(mutant, 0x22, 0, 0, 0);
    if (status != 0x00000080)
        return (NTSTATUS)0xc0000001;
    if (KeReleaseMutex(mutant, 1) != 0 ||
        KeWaitForSingleObject(mutant, 0x22, 0, 0, 0) != 0 ||
        KeReleaseMutex(mutant, 0) != 0)
        return (NTSTATUS)0xc0000002;
    return 0;
}
