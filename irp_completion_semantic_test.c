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

__declspec(dllimport) void IoInitializeIrp(void *irp, USHORT packet_size,
                                           UCHAR stack_size);
__declspec(dllimport) void *IoAllocateIrp(UCHAR stack_size,
                                            UCHAR charge_quota);
__declspec(dllimport) void *IoMakeAssociatedIrp(void *master,
                                                 UCHAR stack_size);
__declspec(dllimport) void IoFreeIrp(void *irp);
__declspec(dllimport) void IoReuseIrp(void *irp, NTSTATUS status);
__declspec(dllimport) NTSTATUS IoSynchronousCallDriver(void *device, void *irp);
__declspec(dllimport) UCHAR IoForwardIrpSynchronously(void *device, void *irp);
__declspec(dllimport) void *IoBuildDeviceIoControlRequest(
    ULONG code, void *device, void *input, ULONG input_length,
    void *output, ULONG output_length, UCHAR internal, void *event, void *iosb);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) UCHAR IoSetThreadHardErrorMode(UCHAR enable);
__declspec(dllimport) ULONG FsRtlQueryMaximumVirtualDiskNestingLevel(void);
__declspec(dllimport) NTSTATUS FsRtlGetVirtualDiskNestingLevel(
    void *device, ULONG *level, ULONG *flags);
__declspec(dllimport) void *IoAllocateWorkItem(void *device);
__declspec(dllimport) void IoQueueWorkItem(
    void *work, void (*callback)(void *, void *), ULONG queue, void *context);
__declspec(dllimport) void IoFreeWorkItem(void *work);
__declspec(dllimport) void *IoBuildSynchronousFsdRequest(
    ULONG major, void *device, void *buffer, ULONG length,
    long long *offset, void *event, void *iosb);
__declspec(dllimport) void IofCompleteRequest(void *irp,
                                              UCHAR priority_boost);
typedef NTSTATUS (*completion_routine)(void *device, void *irp, void *context);
__declspec(dllimport) NTSTATUS IoSetCompletionRoutineEx(
    void *device, void *irp, completion_routine routine, void *context,
    UCHAR on_success, UCHAR on_error, UCHAR on_cancel);
__declspec(dllimport) void *IoAllocateMdl(void *address, ULONG length,
                                          UCHAR secondary, UCHAR quota,
                                          void *irp);
__declspec(dllimport) void IoFreeMdl(void *mdl);
__declspec(dllimport) void MmBuildMdlForNonPagedPool(void *mdl);
__declspec(dllimport) void MmProbeAndLockPages(void *mdl, UCHAR access_mode,
                                               ULONG operation);
__declspec(dllimport) void *MmGetSystemAddressForMdlSafe(void *mdl,
                                                          ULONG priority);
__declspec(dllimport) void *IoSetCancelRoutine(void *irp, void *routine);
__declspec(dllimport) UCHAR IoCancelIrp(void *irp);
__declspec(dllimport) void IoAcquireCancelSpinLock(UCHAR *old_irql);
__declspec(dllimport) void IoReleaseCancelSpinLock(UCHAR old_irql);
__declspec(dllimport) void IoMarkIrpPending(void *irp);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR new_irql);
__declspec(dllimport) void MmUnlockPages(void *mdl);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *driver, ULONG extension_size, struct unicode_string *name,
    ULONG device_type, ULONG characteristics, UCHAR exclusive, void **device);
__declspec(dllimport) void IoDeleteDevice(void *device);
__declspec(dllimport) NTSTATUS IoCallDriver(void *device, void *irp);
__declspec(dllimport) NTSTATUS IoCheckShareAccess(
    ULONG access, ULONG sharing, void *file, ULONG *share, UCHAR update);
__declspec(dllimport) NTSTATUS IoCheckShareAccessEx(
    ULONG access, ULONG sharing, void *file, ULONG *share, UCHAR update,
    const UCHAR *write_access);
__declspec(dllimport) NTSTATUS IoCheckLinkShareAccess(
    ULONG access, ULONG sharing, void *file, ULONG *share, ULONG *link,
    ULONG flags);
__declspec(dllimport) void IoSetShareAccess(
    ULONG access, ULONG sharing, void *file, ULONG *share);
__declspec(dllimport) void IoSetShareAccessEx(
    ULONG access, ULONG sharing, void *file, ULONG *share,
    const UCHAR *write_access);
__declspec(dllimport) void IoSetLinkShareAccess(
    ULONG access, ULONG sharing, void *file, ULONG *share, ULONG *link,
    ULONG flags);
__declspec(dllimport) void IoUpdateShareAccess(void *file, ULONG *share);
__declspec(dllimport) void IoUpdateLinkShareAccessEx(
    void *file, ULONG *share, ULONG *link, UCHAR flags);
__declspec(dllimport) void IoRemoveShareAccess(void *file, ULONG *share);
__declspec(dllimport) void IoRemoveLinkShareAccessEx(
    void *file, ULONG *share, ULONG *link, UCHAR flags);
__declspec(dllimport) void RtlMapGenericMask(ULONG *access, const ULONG *mapping);
__declspec(dllimport) void KeInitializeEvent(void *event, ULONG type,
                                             UCHAR initial_state);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *object, ULONG wait_reason, ULONG wait_mode, UCHAR alertable,
    long long *timeout);

#define STATUS_MORE_PROCESSING_REQUIRED ((NTSTATUS)0xc0000016L)

static unsigned char payload[32] __attribute__((aligned(16))) = {
    0x41, 0x42, 0x43, 0x44
};
static unsigned char mdl_alias_source[8192] __attribute__((aligned(4096))) = {
    [0] = 0x35, [4096] = 0xa2,
};
static unsigned char buffered_input[8] = { 1, 2, 3, 4 };
static unsigned char buffered_output[8];
static unsigned char buffered_device[0x150] __attribute__((aligned(16)));
static unsigned char irp[0xd0 + 0x48] __attribute__((aligned(16)));
static unsigned char irp_more[0xd0 + 0x48] __attribute__((aligned(16)));
static unsigned char irp_cancel_no_routine[0xd0 + 0x48] __attribute__((aligned(16)));
static unsigned char iosb[16] __attribute__((aligned(8)));
static volatile unsigned long callback_count;
static volatile unsigned long cancel_count;
static volatile unsigned long associated_completion_count;
static volatile unsigned long disposal_callbacks;
static void *associated_master_expected;
static void *dispatch_lifetime_device;
static unsigned char dispatch_lifetime_event[0x18] __attribute__((aligned(8)));

static void unload(void *driver)
{
    (void)driver;
}
static volatile ULONG dispatch_lifetime_checked;
static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&callback_count;

static NTSTATUS completion_success(void *device, void *packet, void *context)
{
    if (device || packet != irp || context != (void *)0x1234 ||
        irp[0x41] != 1 || (irp[0xd0 + 3] & 1))
        return (NTSTATUS)0xc0000001L;
    ++callback_count;
    return 0;
}

static NTSTATUS completion_more(void *device, void *packet, void *context)
{
    (void)device;
    if (packet != irp_more || context != (void *)0x5678)
        return (NTSTATUS)0xc0000002L;
    ++callback_count;
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS retain_fsd_request(void *device, void *packet, void *context)
{
    (void)device;
    (void)packet;
    (void)context;
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static unsigned int propagated_pending;

static NTSTATUS completion_propagate_pending(void *device, void *packet,
                                              void *context)
{
    unsigned char *irp = packet;
    unsigned char *stack = *(unsigned char **)(irp + 0xb8);

    (void)device;
    (void)context;
    if (!irp[0x41] || stack[3] != 0x40)
        return (NTSTATUS)0xc000000dL;
    IoMarkIrpPending(packet);
    if (stack[3] == 0x41)
        ++propagated_pending;
    return 0;
}

static NTSTATUS completion_dispose(void *device, void *packet, void *context)
{
    (void)device;
    if (context)
        IoReuseIrp(packet, (NTSTATUS)0xc0000120L);
    else
        IoFreeIrp(packet);
    ++disposal_callbacks;
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS associated_completion(void *device, void *packet,
                                      void *context)
{
    (void)device;
    if (packet != associated_master_expected || context != (void *)0x9abc)
        return (NTSTATUS)0xc0000003L;
    ++associated_completion_count;
    return 0;
}

static void prepare_associated_master(void **master_out)
{
    unsigned char *master = IoAllocateIrp(1, 0);
    unsigned char *stack;

    *master_out = master;
    associated_master_expected = master;
    stack = master + *(USHORT *)(master + 0x02) - 0x48;
    *(UCHAR *)(master + 0x43) = 1;
    *(void **)(master + 0xb8) = stack;
    *(void **)(stack + 0x38) = associated_completion;
    *(void **)(stack + 0x40) = (void *)0x9abc;
    *(UCHAR *)(stack + 3) = 0x41;
}

static void cancel_routine(void *device, void *packet)
{
    if (device != (void *)0xabcd || packet != irp ||
        KeGetCurrentIrql() != 2) {
        IoReleaseCancelSpinLock(*(UCHAR *)((unsigned char *)packet + 0x45));
        return;
    }
    ++cancel_count;
    IoReleaseCancelSpinLock(*(UCHAR *)((unsigned char *)packet + 0x45));
}

static void prepare_irp(unsigned char *packet, void *routine, void *context)
{
    unsigned char *stack;

    IoInitializeIrp(packet, 0xd0 + 0x48, 1);
    *(ULONG *)(packet + 0x30) = 0;
    *(ULONG *)(packet + 0x10) = 0;
    *(UCHAR *)(packet + 0x43) = 1;
    *(void **)(packet + 0xb8) = packet + 0xd0;
    stack = packet + 0xd0;
    *(void **)(stack + 0x38) = routine;
    *(void **)(stack + 0x40) = context;
    *(UCHAR *)(stack + 3) = 0x41;
}

static NTSTATUS device_dispatch(void *device, void *packet)
{
    long long timeout = -1000000;
    unsigned long long value = 0x1122334455667788ULL;
    unsigned long long restored;
    unsigned char *stack = *(void **)((unsigned char *)packet + 0xb8);
    unsigned char *device_body = device;
    void *owner = *(void **)(device_body + 8);
    unsigned char *extension = *(void **)(device_body + 0x138);

    if (device != dispatch_lifetime_device ||
        *(void **)(stack + 0x28) != device)
        return (NTSTATUS)0xc0000020L;
    __asm__ volatile("movq %0, %%xmm6" : : "r"(value) : "xmm6");
    IofCompleteRequest(packet, 0);
    IoDeleteDevice(device);
    if (KeWaitForSingleObject(dispatch_lifetime_event, 0, 0, 0,
                              &timeout) != 0x102)
        return (NTSTATUS)0xc0000025L;
    if (*(volatile ULONG *)((unsigned char *)device + 0x30) != 0x80)
        return (NTSTATUS)0xc0000021L;
    if (!owner || *(void **)(device_body + 8) != owner ||
        !(*(ULONG *)(extension + 0x20) & 2) ||
        *(void **)((unsigned char *)owner + 8) == device)
        return (NTSTATUS)0xc0010050L;
    __asm__ volatile("movq %%xmm6, %0" : "=r"(restored));
    if (restored != value)
        return (NTSTATUS)0xc0010018L;
    dispatch_lifetime_checked = 1;
    return 0;
}

struct completion_ex_case {
    NTSTATUS status;
    UCHAR on_success;
    UCHAR on_error;
    UCHAR on_cancel;
    UCHAR cancelled;
    UCHAR pending;
    UCHAR invoked;
    UCHAR pause;
};

struct completion_ex_context {
    void *device;
    void *irp;
    const struct completion_ex_case *test_case;
    ULONG calls;
    ULONG upper_calls;
    UCHAR invalid_arguments;
};

static NTSTATUS completion_ex_callback(void *device, void *packet, void *arg)
{
    struct completion_ex_context *context = arg;
    unsigned char *irp = packet;

    ++context->calls;
    if (device != context->device || packet != context->irp ||
        *(NTSTATUS *)(irp + 0x30) != context->test_case->status ||
        irp[0x41] != context->test_case->pending ||
        irp[0x44] != context->test_case->cancelled)
        context->invalid_arguments = 1;

    return context->test_case->pause ? STATUS_MORE_PROCESSING_REQUIRED : 0;
}

static NTSTATUS completion_ex_upper(void *device, void *packet, void *arg)
{
    struct completion_ex_context *context = arg;
    unsigned char *irp = packet;

    ++context->upper_calls;
    if (device || packet != context->irp ||
        irp[0x41] != context->test_case->pending)
        context->invalid_arguments = 1;
    return 0;
}

static NTSTATUS completion_ex_dispatch(void *device, void *packet)
{
    unsigned char *irp = packet;
    const struct completion_ex_case *test_case = *(void **)(irp + 0x78);

    (void)device;
    if (test_case->cancelled)
        IoCancelIrp(packet);
    if (test_case->pending)
        IoMarkIrpPending(packet);
    *(NTSTATUS *)(irp + 0x30) = test_case->status;
    IofCompleteRequest(packet, 0);
    return test_case->status;
}

static NTSTATUS test_completion_ex(void *driver)
{
    static const struct completion_ex_case cases[] = {
        { .status = 0x40000000L, .on_success = 1, .invoked = 1 },
        { .status = (NTSTATUS)0xc0000001L, .on_error = 2, .invoked = 1 },
        { .status = (NTSTATUS)0xc0000001L, .on_success = 1, .pending = 1 },
        { .on_error = 1, .cancelled = 1 },
        { .on_cancel = 1, .cancelled = 1, .invoked = 1 },
        { .on_cancel = 1 },
        { .status = (NTSTATUS)0xc0000001L, .on_cancel = 1, .cancelled = 1,
          .invoked = 1 },
        { .status = (NTSTATUS)0xc0000001L, .on_error = 1, .cancelled = 1,
          .invoked = 1 },
        { .on_success = 1, .cancelled = 1, .invoked = 1 },
        { .on_success = 1, .invoked = 1, .pause = 1 },
    };
    void **major_read = (void **)((unsigned char *)driver + 0x88);
    void *previous_dispatch = *major_read;
    void *device = 0;
    NTSTATUS result = 0;

    if (IoCreateDevice(driver, 0, 0, 0x15, 0, 0, &device) || !device)
        return (NTSTATUS)0xc0010070L;
    *major_read = completion_ex_dispatch;
    for (unsigned int index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        const struct completion_ex_case *test_case = &cases[index];
        unsigned char *packet = IoAllocateIrp(2, 0);
        struct completion_ex_context context;
        unsigned char *lower, *upper;

        if (!packet) {
            result = (NTSTATUS)0xc0010071L;
            break;
        }
        context.device = device;
        context.irp = packet;
        context.test_case = test_case;
        context.calls = 0;
        context.upper_calls = 0;
        context.invalid_arguments = 0;
        lower = packet + 0xd0;
        upper = lower + 0x48;
        packet[0x43] = 2;
        *(void **)(packet + 0xb8) = upper;
        *(const void **)(packet + 0x78) = test_case;
        lower[0] = 3;
        lower[3] = 0x20;

        if (IoSetCompletionRoutineEx(device, packet, completion_ex_callback,
                                     &context, 0, 0, 0) !=
                (NTSTATUS)0xc000000dL || lower[3] != 0x20 ||
            *(void **)(lower + 0x38) || *(void **)(lower + 0x40)) {
            result = (NTSTATUS)0xc0010072L;
            IoFreeIrp(packet);
            break;
        }
        if (IoSetCompletionRoutineEx(device, packet, completion_ex_callback,
                                     &context, test_case->on_success,
                                     test_case->on_error, test_case->on_cancel) ||
            lower[3] != 0xe0 || !*(void **)(lower + 0x38) ||
            !*(void **)(lower + 0x40)) {
            result = (NTSTATUS)0xc0010073L;
            IoFreeIrp(packet);
            break;
        }

        *(void **)(upper + 0x28) = device;
        *(completion_routine *)(upper + 0x38) = completion_ex_upper;
        *(void **)(upper + 0x40) = &context;
        upper[3] = 0xe0;
        if (IoCallDriver(device, packet) != test_case->status ||
            context.calls != test_case->invoked || context.invalid_arguments ||
            context.upper_calls != !test_case->pause ||
            packet[0x43] != (test_case->pause ? 2 : 4)) {
            result = (NTSTATUS)(0xc0010080UL + index);
        } else if (test_case->pause) {
            IofCompleteRequest(packet, 0);
            if (packet[0x43] != 4 || context.calls != 1 ||
                context.upper_calls != 1 || context.invalid_arguments)
                result = (NTSTATUS)0xc0010074L;
        }
        IoFreeIrp(packet);
        if (result)
            break;
    }
    *major_read = previous_dispatch;
    IoDeleteDevice(device);
    return result;
}

static NTSTATUS test_share_access(void)
{
    const NTSTATUS sharing_violation = (NTSTATUS)0xc0000043L;
    const UCHAR read_only = 0;
    static ULONG ignore_sharing[0x58 / sizeof(ULONG)]
        __attribute__((aligned(8))) = { 1 };
    static UCHAR reader[0xd8] __attribute__((aligned(8)));
    static UCHAR candidate[0xd8] __attribute__((aligned(8)));
    ULONG share[7], link[3];

    IoSetShareAccess(0x20, 1, reader, share);
    if (share[0] != 1 || share[1] != 1 || share[4] != 1 ||
        reader[0x4a] != 1 || reader[0x4d] != 1)
        return (NTSTATUS)0xc0010062L;
    if (IoCheckShareAccess(2, 7, candidate, share, 1) != sharing_violation ||
        IoCheckShareAccess(1, 0, candidate, share, 1) != sharing_violation ||
        share[0] != 1 || share[2])
        return (NTSTATUS)0xc0010063L;
    if (IoCheckShareAccessEx(1, 0, candidate, share, 0, &read_only) ||
        candidate[0x4a] != 1 || candidate[0x4d] != 1 || share[0] != 1)
        return (NTSTATUS)0xc0010064L;
    IoUpdateShareAccess(candidate, share);
    IoRemoveShareAccess(reader, share);
    if (share[0] != 1 || share[1] != 1 || share[4] != 1)
        return (NTSTATUS)0xc0010065L;
    IoRemoveShareAccess(candidate, share);
    IoSetShareAccessEx(0x10000, 0, reader, share, &read_only);
    if (share[0] != 1 || share[3] != 1 || share[4] != 1 || share[6])
        return (NTSTATUS)0xc0010066L;
    candidate[0x4d] = 0x7f;
    if (IoCheckShareAccess(0x80, 0, candidate, share, 1) ||
        share[0] != 1 || candidate[0x4a] || candidate[0x4b] ||
        candidate[0x4c] || candidate[0x4d] != 0x7f)
        return (NTSTATUS)0xc0010067L;
    *(ULONG **)(candidate + 0xd0) = ignore_sharing;
    if (IoCheckShareAccess(0x10000, 0, candidate, share, 1) ||
        candidate[0x4c] != 1 || share[0] != 1)
        return (NTSTATUS)0xc0010068L;
    IoUpdateShareAccess(candidate, share);
    IoRemoveShareAccess(candidate, share);
    *(ULONG **)(candidate + 0xd0) = 0;
    if (share[0] != 1 || share[3] != 1)
        return (NTSTATUS)0xc0010069L;

    for (unsigned int index = 0; index < 3; ++index)
        link[index] = 0;
    IoSetLinkShareAccess(0x10000, 3, reader, share, link, 0x80);
    if (share[3] != 1 || link[0] != 1 || link[1] || link[2] ||
        IoCheckLinkShareAccess(1, 3, candidate, share, link, 0) ||
        IoCheckLinkShareAccess(1, 3, candidate, share, link, 0x40) !=
            sharing_violation ||
        IoCheckLinkShareAccess(0x10000, 7, candidate, share, link, 0) !=
            sharing_violation)
        return (NTSTATUS)0xc001006aL;
    IoUpdateLinkShareAccessEx(reader, share, link, 0x80);
    if (share[0] != 2 || share[3] != 2 || link[0] != 2 || link[1])
        return (NTSTATUS)0xc001006bL;
    IoRemoveLinkShareAccessEx(reader, share, link, 0x80);
    IoRemoveLinkShareAccessEx(reader, share, link, 0x80);
    for (unsigned int index = 0; index < 7; ++index)
        if (share[index])
            return (NTSTATUS)0xc001006cL;
    if (link[0] || link[1] || link[2])
        return (NTSTATUS)0xc001006dL;
    return 0;
}

static NTSTATUS synchronous_dispatch(void *device, void *packet)
{
    unsigned char *irp = packet;
    unsigned char *stack = *(void **)(irp + 0xb8);
    UCHAR pending = stack[1];

    (void)device;
    *(ULONG *)(irp + 0x30) = 0xc0000022;
    *(unsigned long long *)(irp + 0x38) = 0x12345678UL + *(ULONG *)(stack + 8);
    if (pending)
        IoMarkIrpPending(packet);
    IofCompleteRequest(packet, 0);
    return pending ? 0x103 : (NTSTATUS)0xc0000001;
}

static NTSTATUS test_synchronous_dispatch(void *driver, void *device)
{
    void **major = (void **)((unsigned char *)driver + 0x70);
    void *previous = *major;
    NTSTATUS result = 0;

    *major = synchronous_dispatch;
    for (UCHAR pending = 0; pending <= 1; ++pending) {
        unsigned char *irp = IoAllocateIrp(1, 0);
        NTSTATUS status;

        if (!irp) {
            result = (NTSTATUS)0xc000009a;
            break;
        }
        irp[0xd1] = pending;
        status = IoSynchronousCallDriver(device, irp);
        if (status != (NTSTATUS)(pending ? 0xc0000022 : 0xc0000001) ||
            *(ULONG *)(irp + 0x30) != 0xc0000022 ||
            *(unsigned long long *)(irp + 0x38) != 0x12345678)
            result = (NTSTATUS)0xc0010070;
        IoFreeIrp(irp);
        if (result)
            break;
    }
    for (UCHAR pending = 0; !result && pending <= 1; ++pending) {
        unsigned char *irp = IoAllocateIrp(2, 0);
        unsigned char *current_stack;

        if (!irp) {
            result = (NTSTATUS)0xc000009a;
            break;
        }
        /* Position this caller-owned IRP as received by the upper driver. */
        current_stack = *(unsigned char **)(irp + 0xb8) - 0x48;
        *(unsigned char **)(irp + 0xb8) = current_stack;
        irp[0x43] = 2;
        current_stack[1] = pending;
        current_stack[3] = 0x05;
        *(ULONG *)(current_stack + 8) = 0x1234;
        if (!IoForwardIrpSynchronously(device, irp) ||
            *(ULONG *)(irp + 0x30) != 0xc0000022 ||
            *(unsigned long long *)(irp + 0x38) != 0x123468acULL ||
            current_stack[3] != 0x05)
            result = (NTSTATUS)0xc001007bL;
        IoFreeIrp(irp);
    }
    if (!result) {
        unsigned char *irp = IoAllocateIrp(1, 0);

        if (!irp)
            result = (NTSTATUS)0xc000009a;
        else {
            *(unsigned char **)(irp + 0xb8) -= 0x48;
            irp[0x43] = 1;
            if (IoForwardIrpSynchronously(device, irp) || irp[0x43] != 1)
                result = (NTSTATUS)0xc001007cL;
            IoFreeIrp(irp);
        }
    }
    *major = previous;
    return result;
}

static NTSTATUS test_device_control_builder(void)
{
    static UCHAR device[0x150] __attribute__((aligned(8)));
    static UCHAR input[8] = {0x12, 0x34, 0x56, 0x78};
    static UCHAR output[16];
    static const struct {
        UCHAR input_present;
        UCHAR output_present;
        ULONG input_length;
        ULONG output_length;
    } cases[] = {
        {1, 1, 4, 16}, {1, 1, 8, 2}, {0, 1, 0, 16},
        {1, 0, 4, 0}, {0, 0, 0, 0}, {0, 0, 4, 8},
        {1, 1, 0, 0}, {1, 1, 0, 16}, {0, 1, 4, 0},
    };
    UCHAR *thread = KeGetCurrentThread();
    ULONG saved_flags = *(ULONG *)(thread + 0x510);
    ULONG saved_boost = *(ULONG *)(thread + 0x550);
    NTSTATUS result = 0;

    *(UCHAR *)(device + 0x4c) = 2;
    /* Both DO_* bits are set deliberately. The IOCTL method still governs. */
    *(ULONG *)(device + 0x30) = 0x14;
    for (ULONG method = 0; method < 4 && !result; ++method) {
        for (ULONG index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
            UCHAR event[0x18] __attribute__((aligned(8)));
            unsigned long long iosb[2] = {0x103, 0};
            void *in = cases[index].input_present ? input : 0;
            void *out = cases[index].output_present ? output : 0;
            ULONG in_length = cases[index].input_length;
            ULONG out_length = cases[index].output_length;
            ULONG allocation = in_length > out_length ? in_length : out_length;
            ULONG expected_flags = 0;
            ULONG priority = index % 3;
            ULONG expected_priority = priority;
            UCHAR *irp;
            UCHAR *stack;
            UCHAR *system;
            UCHAR *mdl;
            long long no_wait = 0;

            *(ULONG *)(thread + 0x510) =
                (saved_flags & ~0xe00UL) | (priority << 9);
            *(ULONG *)(thread + 0x550) = index == 1;
            if (index == 1 && expected_priority < 2)
                expected_priority = 2;
            KeInitializeEvent(event, 0, 0);
            for (ULONG byte = 0; byte < sizeof(output); ++byte)
                output[byte] = 0;
            irp = IoBuildDeviceIoControlRequest(
                0x222000 | method, device, in, in_length, out, out_length,
                index & 1 ? 2 : 0, event, iosb);
            if (!irp) {
                result = (NTSTATUS)0xc00100a0L;
                break;
            }
            stack = *(UCHAR **)(irp + 0xb8) - 0x48;
            system = *(UCHAR **)(irp + 0x18);
            mdl = *(UCHAR **)(irp + 8);
            if (method == 0 && allocation)
                expected_flags = out ? 0x70 : 0x30;
            else if ((method == 1 || method == 2) && in)
                expected_flags = 0x30;
            expected_flags |= (expected_priority + 1) << 17;
            if (*(USHORT *)irp != 6 || irp[0x40] || irp[0x42] != 2 ||
                irp[0x43] != 3 || stack[0] != (index & 1 ? 15 : 14) ||
                *(ULONG *)(stack + 8) != out_length ||
                *(ULONG *)(stack + 0x10) != in_length ||
                *(ULONG *)(stack + 0x18) != (0x222000 | method) ||
                *(void **)(irp + 0x48) != iosb ||
                *(void **)(irp + 0x50) != event ||
                *(void **)(irp + 0x98) != thread ||
                *(void **)(irp + 0x28) != thread + 0x4b0 ||
                *(void **)(thread + 0x4b0) != irp + 0x20 ||
                *(ULONG *)(irp + 0x10) != expected_flags ||
                !!system != !!(expected_flags & 0x10) ||
                *(void **)(stack + 0x20) != (method == 3 ? in : 0) ||
                *(void **)(irp + 0x70) !=
                    (method == 3 || (method == 0 && allocation) ? out : 0) ||
                !!mdl != !!((method == 1 || method == 2) && out)) {
                result = (NTSTATUS)0xc00100a1L;
            }
            if (system && in && in_length && system[0] != input[0])
                result = (NTSTATUS)0xc00100a2L;
            if (mdl && ((*(USHORT *)(mdl + 0xa) & 0x82) !=
                         (method == 2 ? 0x82 : 2) ||
                        *(ULONG *)(mdl + 0x28) != out_length))
                result = (NTSTATUS)0xc00100a3L;
            if (result) {
                if (mdl) {
                    MmUnlockPages(mdl);
                    IoFreeMdl(mdl);
                    *(void **)(irp + 8) = 0;
                }
                IoFreeIrp(irp);
                break;
            }
            if (out && out_length) {
                if (method == 0)
                    system[0] = 0xa5;
                else
                    output[0] = 0xa5;
            }
            *(ULONG *)(irp + 0x30) = 0;
            *(unsigned long long *)(irp + 0x38) = out && out_length ? 1 : 0;
            irp[0x43] = 1;
            *(void **)(irp + 0xb8) = irp + 0xd0;
            IofCompleteRequest(irp, 0);
            if (KeWaitForSingleObject(event, 0, 0, 0, &no_wait) ||
                (ULONG)iosb[0] || iosb[1] != (out && out_length ? 1 : 0) ||
                (out && out_length && output[0] != 0xa5)) {
                result = (NTSTATUS)0xc00100a4L;
                break;
            }
        }
    }
    *(ULONG *)(thread + 0x510) = saved_flags;
    *(ULONG *)(thread + 0x550) = saved_boost;
    if (result)
        return result;

    /* Neither-method pointers stay opaque, including invalid addresses. */
    {
        UCHAR *irp = IoBuildDeviceIoControlRequest(
            0x222003, device, (void *)1, 16, (void *)2, 32, 0, 0, 0);

        if (!irp || *(void **)(irp + 0x70) != (void *)2)
            return (NTSTATUS)0xc00100a5L;
        IoFreeIrp(irp);
    }
    /* Copy faults, MDL allocation failure and lock failure all unwind. */
    if (IoBuildDeviceIoControlRequest(
            0x222000, device, (void *)1, 16, output, 16, 0, 0, 0) ||
        IoBuildDeviceIoControlRequest(
            0x222001, device, input, 4, output, 0xffffffff, 0, 0, 0) ||
        IoBuildDeviceIoControlRequest(
            0x222002, device, input, 4, (void *)1, 16, 0, 0, 0))
        return (NTSTATUS)0xc00100a6L;
    return 0;
}

struct nesting_case {
    NTSTATUS status;
    ULONG information;
    ULONG version;
    ULONG backing;
    ULONG nesting_flags;
    ULONG depth;
    NTSTATUS expected_status;
    ULONG expected_depth;
    ULONG expected_flags;
    UCHAR pending;
};

#ifndef WHISKY_NESTING_TEST_MAXIMUM
#define WHISKY_NESTING_TEST_MAXIMUM 2
#endif

static const struct nesting_case *active_nesting_case;
static void *nesting_work;
static UCHAR nesting_dispatch_valid;

static void nesting_complete(void *device, void *packet)
{
    const struct nesting_case *scenario = active_nesting_case;
    UCHAR *irp = packet;
    ULONG *buffer = *(ULONG **)(irp + 0x18);

    (void)device;
    buffer[0] = scenario->version;
    buffer[1] = scenario->backing;
    buffer[2] = 0xff;
    buffer[3] = scenario->nesting_flags;
    buffer[4] = scenario->depth;
    *(NTSTATUS *)(irp + 0x30) = scenario->status;
    *(unsigned long long *)(irp + 0x38) = scenario->information;
    IofCompleteRequest(irp, 0);
}

static NTSTATUS nesting_dispatch(void *device, void *packet)
{
    const struct nesting_case *scenario = active_nesting_case;
    UCHAR *irp = packet;
    UCHAR *stack = *(UCHAR **)(irp + 0xb8);
    ULONG *buffer = *(ULONG **)(irp + 0x18);
    UCHAR *requestor = *(UCHAR **)(irp + 0x98);
    NTSTATUS status = scenario->status;

    nesting_dispatch_valid = stack[0] == 14 && !irp[0x40] &&
        *(ULONG *)(stack + 8) == 20 && *(ULONG *)(stack + 0x10) == 8 &&
        *(ULONG *)(stack + 0x18) == 0x2d1190 && buffer[0] == 1 &&
        buffer[1] == 0 && (*(ULONG *)(requestor + 0x510) & 0x10);
    if (scenario->pending) {
        IoMarkIrpPending(packet);
        IoQueueWorkItem(nesting_work, nesting_complete, 1, packet);
        return 0x103;
    }
    nesting_complete(device, packet);
    return status;
}

static NTSTATUS test_virtual_disk_nesting(void *driver)
{
    static const struct nesting_case cases[] = {
        { 0, 20, 1, 0, 0, 1, 0, 1, 1, 0 },
        { 0, 20, 1, 1, 3, 9, 0, 2, 2, 1 },
        { 0, 20, 1, 0, 2, 0, 0, 0, 3, 0 },
        { 0, 20, 2, 1, 2, 1, 0, 0, 1, 0 },
        { 0, 19, 1, 1, 2, 1, 0, 0, 1, 0 },
        { (NTSTATUS)0xc0000010L, 0, 1, 1, 2, 1, 0, 0, 1, 0 },
        { (NTSTATUS)0xc000009aL, 0, 1, 1, 2, 1,
          (NTSTATUS)0xc000009aL, 0, 1, 0 },
    };
    UCHAR *thread = KeGetCurrentThread();
    void **dispatch = (void **)((UCHAR *)driver + 0x70) + 14;
    void *previous_dispatch = *dispatch;
    void *disk = 0, *other = 0;
    ULONG level = 0xff, flags = 0xfe;
    NTSTATUS result = (NTSTATUS)0xc00100b0L;
    UCHAR original_mode = IoSetThreadHardErrorMode(1);

    if (IoCreateDevice(driver, 0, 0, 7, 0, 0, &disk) ||
        IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &other))
        goto out;
    nesting_work = IoAllocateWorkItem(disk);
    if (!nesting_work || FsRtlQueryMaximumVirtualDiskNestingLevel() !=
            WHISKY_NESTING_TEST_MAXIMUM)
        goto out;
    if (FsRtlGetVirtualDiskNestingLevel(other, &level, &flags) !=
            (NTSTATUS)0xc0000010L || level != 0xff || flags != 0xfe)
        goto out;

    *dispatch = nesting_dispatch;
    for (ULONG i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const struct nesting_case *scenario = &cases[i];
        UCHAR enable = !(i & 1);
        ULONG expected_depth = scenario->expected_depth;
        ULONG thread_flags;
        NTSTATUS status;

        if (expected_depth > WHISKY_NESTING_TEST_MAXIMUM)
            expected_depth = WHISKY_NESTING_TEST_MAXIMUM;
        IoSetThreadHardErrorMode(enable);
        thread_flags = *(ULONG *)(thread + 0x510);
        active_nesting_case = scenario;
        nesting_dispatch_valid = 0;
        level = 0xff;
        flags = 0xfe;
        status = FsRtlGetVirtualDiskNestingLevel(disk, &level, i ? &flags : 0);
        if (!nesting_dispatch_valid || status != scenario->expected_status ||
            level != expected_depth ||
            flags != (i ? scenario->expected_flags : 0xfe) ||
            *(ULONG *)(thread + 0x510) != thread_flags) {
            result = (NTSTATUS)(0xc00100b1UL + i);
            goto out;
        }
    }
    result = 0;

out:
    *dispatch = previous_dispatch;
    IoSetThreadHardErrorMode(original_mode);
    if (nesting_work)
        IoFreeWorkItem(nesting_work);
    if (other)
        IoDeleteDevice(other);
    if (disk)
        IoDeleteDevice(disk);
    return result;
}

NTSTATUS DriverEntry(void *driver_object, struct unicode_string *registry_path)
{
    void *mdl;
    void *mapped;
    void *master;
    void *child_a;
    void *child_b;
    void *buffered_irp;
    void *system_buffer;
    void *direct_mdl;
    void *dispatch_irp;
    void *named_device;
    void *volume_device;
    void *collision_device = (void *)1;
    const ULONG access_mapping[] = {0x40000001, 0x02, 0x04, 0x08};
    ULONG access = 0x80000100;
    unsigned short device_name_buffer[] = {
        '\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\',
        'W', 'h', 'i', 's', 'k', 'y', 'I', 'r', 'p', 'C', 'o', 'l', 'l'
    };
    struct unicode_string device_name = {
        sizeof(device_name_buffer), sizeof(device_name_buffer), 0,
        device_name_buffer
    };

    (void)driver_object;
    (void)registry_path;
    if (force_base_relocation != (unsigned long long)(void *)&callback_count)
        return (NTSTATUS)0xc0000010L;
    RtlMapGenericMask(&access, access_mapping);
    if (access != 0x103)
        return (NTSTATUS)0xc0010015L;
    {
        NTSTATUS status = test_share_access();

        if (status)
            return status;
    }
    {
        NTSTATUS status = test_device_control_builder();

        if (status)
            return status;
    }
    {
        NTSTATUS status = test_virtual_disk_nesting(driver_object);

        if (status)
            return status;
    }
    {
        NTSTATUS status = test_completion_ex(driver_object);

        if (status)
            return status;
    }

    {
        static unsigned short missing_parent[] =
            L"\\WhiskyAbsentDirectory\\Device";
        static unsigned short relative_name[] = L"WhiskyRelativeDevice";
        struct unicode_string missing = {
            sizeof(missing_parent) - sizeof(USHORT), sizeof(missing_parent), 0,
            missing_parent
        };
        struct unicode_string relative = {
            sizeof(relative_name) - sizeof(USHORT), sizeof(relative_name), 0,
            relative_name
        };
        void *failed_device = (void *)1;

        if (IoCreateDevice(driver_object, 0, &relative, 0x22, 0, 0,
                           &failed_device) != (NTSTATUS)0xc000003bL ||
            failed_device)
            return (NTSTATUS)0xc001004dL;
        failed_device = (void *)1;
        if (IoCreateDevice(driver_object, 0, &missing, 0x22, 0, 0,
                           &failed_device) != (NTSTATUS)0xc000003aL ||
            failed_device)
            return (NTSTATUS)0xc001004eL;
        failed_device = (void *)1;
        if (IoCreateDevice(driver_object, 0xfffffff8UL, &device_name,
                           0x22, 0, 0, &failed_device) != (NTSTATUS)0xc000000dL ||
            failed_device || *(void **)((unsigned char *)driver_object + 8))
            return (NTSTATUS)0xc001004fL;
    }

    if (IoCreateDevice(driver_object, 0, &device_name, 0x15, 0, 0,
                       &named_device) != 0)
        return (NTSTATUS)0xc0010010L;
    {
        NTSTATUS status = test_synchronous_dispatch(driver_object, named_device);

        if (status) {
            IoDeleteDevice(named_device);
            return status;
        }
    }
    unsigned char *invalid_irp = IoAllocateIrp(1, 0);
    if (!invalid_irp)
        return (NTSTATUS)0xc0010016L;
    *(UCHAR *)(invalid_irp + 0xd0) = 0;
    *(void **)(invalid_irp + 0x48) = iosb;
    *(unsigned long long *)(invalid_irp + 0x38) = 0x3401;
    *(ULONG *)iosb = 0;
    UCHAR dispatch_irql = KeRaiseIrqlToDpcLevel();
    NTSTATUS dispatch_status = IoCallDriver(named_device, invalid_irp);
    UCHAR completion_irql = KeGetCurrentIrql();

    KeLowerIrql(dispatch_irql);
    if (dispatch_status != (NTSTATUS)0xc0000010L || completion_irql != 2 ||
        *(ULONG *)iosb != 0xc0000010UL ||
        *(unsigned long long *)(iosb + 8) != 0x3401 ||
        *(UCHAR *)(invalid_irp + 0x43) != 3)
        return (NTSTATUS)0xc0010017L;
    IoFreeIrp(invalid_irp);
    if (IoCreateDevice(driver_object, 0, &device_name, 0x15, 0, 0,
                       &collision_device) != (NTSTATUS)0xc0000035L ||
        collision_device ||
        *(void **)((unsigned char *)driver_object + 8) != named_device ||
        *(void **)((unsigned char *)named_device + 0x10))
        return (NTSTATUS)0xc0010011L;
    IoDeleteDevice(named_device);
    if (*(void **)((unsigned char *)driver_object + 8))
        return (NTSTATUS)0xc0010012L;

    if (IoCreateDevice(driver_object, 17, 0, 7, 0x80, 1,
                       &volume_device) != 0)
        return (NTSTATUS)0xc0010013L;
    unsigned char *disk = volume_device;
    unsigned char *vpb = *(unsigned char **)(disk + 0x38);
    unsigned char *device_extension = *(unsigned char **)(disk + 0x138);
    if (*(USHORT *)(disk + 2) != 0x161 ||
        *(ULONG *)(disk + 0x30) != 0xc8 ||
        *(void **)(disk + 0x40) != disk + 0x150 ||
        *(ULONG *)(disk + 0x98) != 0 ||
        *(ULONG *)(disk + 0xa0) != 0x280014 ||
        *(void **)(disk + 0xa8) != disk + 0xa8 ||
        *(ULONG *)(disk + 0x11c) != 1 ||
        *(USHORT *)(disk + 0x130) != 0x200 ||
        device_extension != disk + 0x168 ||
        *(void **)(device_extension + 0x28) ||
        !vpb || *(ULONG *)vpb != 0x60000a ||
        *(void **)(vpb + 0x10) != disk)
        return (NTSTATUS)0xc0010014L;
    IoDeleteDevice(volume_device);

    dispatch_lifetime_device = 0;
    dispatch_lifetime_checked = 0;
    KeInitializeEvent(dispatch_lifetime_event, 0, 0);
    if (IoCreateDevice(driver_object, 0, 0, 0x15, 0, 0,
                       &dispatch_lifetime_device) != 0 ||
        !dispatch_lifetime_device)
        return (NTSTATUS)0xc0000022L;
    *(void **)((unsigned char *)driver_object + 0x70) = device_dispatch;
    dispatch_irp = IoAllocateIrp(1, 0);
    if (!dispatch_irp)
        return (NTSTATUS)0xc0000023L;
    *(UCHAR *)((unsigned char *)dispatch_irp + 0xd0) = 0;
    if (IoCallDriver(dispatch_lifetime_device, dispatch_irp) != 0 ||
        !dispatch_lifetime_checked) {
        IoFreeIrp(dispatch_irp);
        return (NTSTATUS)0xc0000024L;
    }
    IoFreeIrp(dispatch_irp);
    dispatch_lifetime_device = 0;

    prepare_irp(irp, completion_success, (void *)0x1234);
    *(void **)(irp + 0x48) = iosb;
    *(UCHAR *)(irp + 0x40) = 0;
    *(UCHAR *)(irp + 0x44) = 1;
    IofCompleteRequest(irp, 0);
    if (callback_count != 1)
        return (NTSTATUS)0xc0000011L;
    if (*(ULONG *)iosb != 0)
        return (NTSTATUS)0xc0000012L;
    if (*(UCHAR *)(irp + 0x41) != 1)
        return (NTSTATUS)0xc0000013L;
    if (*(UCHAR *)(irp + 0x43) != 3)
        return (NTSTATUS)0xc0000014L;

    prepare_irp(irp, 0, 0);
    *(void **)(irp + 0xd0 + 0x28) = (void *)0xabcd;
    {
        UCHAR old_irql;
        void *first, *second, *third;

        IoAcquireCancelSpinLock(&old_irql);
        first = IoSetCancelRoutine(irp, cancel_routine);
        second = IoSetCancelRoutine(irp, 0);
        third = IoSetCancelRoutine(irp, cancel_routine);
        IoReleaseCancelSpinLock(old_irql);
        if (first || second != cancel_routine || third)
            return (NTSTATUS)0xc0010048L;
    }
    if (!IoCancelIrp(irp) || cancel_count != 1 ||
        *(UCHAR *)(irp + 0x44) != 1 || KeGetCurrentIrql() != 0 ||
        IoCancelIrp(irp))
        return (NTSTATUS)0xc0000017L;
    {
        unsigned char *packet = IoAllocateIrp(2, 0);
        unsigned char *lower, *upper;

        if (!packet)
            return (NTSTATUS)0xc0010049L;
        lower = packet + 0xd0;
        upper = lower + 0x48;
        packet[0x43] = 1;
        *(void **)(packet + 0xb8) = lower;
        lower[3] = 0x40;
        upper[3] = 0x40;
        *(void **)(lower + 0x38) = completion_propagate_pending;
        IoMarkIrpPending(packet);
        if (lower[3] != 0x41 || packet[0x41]) {
            IoFreeIrp(packet);
            return (NTSTATUS)0xc001004aL;
        }
        *(ULONG *)(packet + 0x30) = 0;
        propagated_pending = 0;
        IofCompleteRequest(packet, 0);
        if (!packet[0x41] || propagated_pending != 1) {
            IoFreeIrp(packet);
            return (NTSTATUS)0xc001004bL;
        }
        IoFreeIrp(packet);
    }

    prepare_irp(irp_cancel_no_routine, 0, 0);
    if (IoCancelIrp(irp_cancel_no_routine) ||
        *(UCHAR *)(irp_cancel_no_routine + 0x44) != 1)
        return (NTSTATUS)0xc0000018L;

    prepare_irp(irp_more, completion_more, (void *)0x5678);
    IofCompleteRequest(irp_more, 0);
    if (callback_count != 2 || *(UCHAR *)(irp_more + 0x43) != 2)
        return (NTSTATUS)0xc0000004L;

    disposal_callbacks = 0;
    for (unsigned int reuse = 0; reuse < 2; ++reuse) {
        unsigned char *packet = IoAllocateIrp(1, 0);
        unsigned char *stack;

        if (!packet)
            return (NTSTATUS)0xc0010043L;
        stack = packet + 0xd0;
        packet[0x43] = 1;
        *(void **)(packet + 0xb8) = stack;
        stack[3] = 0x40;
        *(void **)(stack + 0x38) = completion_dispose;
        *(void **)(stack + 0x40) = reuse ? packet : 0;
        IofCompleteRequest(packet, 0);
        if (disposal_callbacks != reuse + 1)
            return (NTSTATUS)0xc0010044L;
        if (reuse) {
            if (packet[0x43] != 2 || *(ULONG *)(packet + 0x30) != 0xc0000120UL ||
                *(void **)(packet + 0xb8) != stack + 0x48)
                return (NTSTATUS)0xc0010045L;
            IoFreeIrp(packet);
        }
    }

    prepare_irp(irp, 0, 0);
    mdl = IoAllocateMdl(payload, sizeof(payload), 0, 0, irp);
    if (!mdl)
        return (NTSTATUS)0xc0000005L;
    MmProbeAndLockPages(mdl, 0, 0);
    if ((*(USHORT *)((unsigned char *)mdl + 0x0a) & 0x0002) == 0)
        return (NTSTATUS)0xc0000008L;
    mapped = MmGetSystemAddressForMdlSafe(mdl, 0);
    if (!mapped || *(unsigned char *)mapped != payload[0] ||
        (*(unsigned long long *)((unsigned char *)mdl + 0x30) >> 40))
        return (NTSTATUS)0xc0000006L;
    {
        unsigned char completion_event[0x18] __attribute__((aligned(8)));
        long long no_wait = 0;

        KeInitializeEvent(completion_event, 0, 0);
        *(ULONG *)iosb = 0x103;
        *(void **)(irp + 0x48) = iosb;
        *(void **)(irp + 0x50) = completion_event;
        IofCompleteRequest(irp, 0);
        if (KeWaitForSingleObject(completion_event, 0, 0, 0, &no_wait) ||
            *(ULONG *)iosb)
            return (NTSTATUS)0xc0010042L;
    }
    if (*(void **)(irp + 0x08) != mdl ||
        (*(USHORT *)((unsigned char *)mdl + 0x0a) & 0x0003) != 0 ||
        MmGetSystemAddressForMdlSafe(mdl, 0))
        return (NTSTATUS)0xc0000007L;
    {
        void *first_alias = 0;

        for (unsigned int page = 0; page < 2; ++page) {
            unsigned char *source = mdl_alias_source + page * 4096;
            unsigned char observed = 0;
            void *alias_mdl = IoAllocateMdl(source, 1, 0, 0, 0);

            if (!alias_mdl)
                return (NTSTATUS)0xc0010043L;
            MmProbeAndLockPages(alias_mdl, 0, 0);
            mapped = MmGetSystemAddressForMdlSafe(alias_mdl, 0xc0000020UL);
            if (mapped)
                observed = *(const unsigned char *)mapped;
            MmUnlockPages(alias_mdl);
            IoFreeMdl(alias_mdl);
            if (!mapped || observed != *source)
                return (NTSTATUS)0xc0010044L;
            if (!page)
                first_alias = mapped;
            else if (mapped != first_alias)
                return (NTSTATUS)0xc0010045L;
        }
    }
    MmProbeAndLockPages(mdl, 0, 1);
    {
        UCHAR previous_irql = KeRaiseIrqlToDpcLevel();
        USHORT flags;
        UCHAR observed = 0;
        void *again;

        mapped = MmGetSystemAddressForMdlSafe(mdl, 0x40000010UL);
        again = MmGetSystemAddressForMdlSafe(mdl, 0x40000010UL);
        if (mapped)
            observed = *(unsigned char *)mapped;
        MmUnlockPages(mdl);
        flags = *(USHORT *)((unsigned char *)mdl + 0x0a);
        KeLowerIrql(previous_irql);
        if (!mapped || again != mapped || observed != payload[0])
            return (NTSTATUS)0xc0010040L;
        if ((flags & 0x0003) || MmGetSystemAddressForMdlSafe(mdl, 0))
            return (NTSTATUS)0xc0010041L;
    }
    IoFreeMdl(mdl);
    *(void **)(irp + 0x08) = 0;

    prepare_associated_master(&master);
    if (!master || *(ULONG *)((unsigned char *)master + 0x18) != 0)
        return (NTSTATUS)0xc0000009L;
    child_a = IoMakeAssociatedIrp(master, 1);
    child_b = IoMakeAssociatedIrp(master, 1);
    if (!child_a || !child_b)
        return (NTSTATUS)0xc000000aL;
    if (*(ULONG *)((unsigned char *)master + 0x18) != 2)
        return (NTSTATUS)0xc000001aL;
    if ((*(ULONG *)((unsigned char *)child_a + 0x10) & 8) == 0)
        return (NTSTATUS)0xc000001bL;
    if (*(void **)((unsigned char *)child_a + 0x18) != master)
        return (NTSTATUS)0xc000001cL;
    *(UCHAR *)((unsigned char *)child_a + 0x43) = 1;
    *(void **)((unsigned char *)child_a + 0xb8) =
        (unsigned char *)child_a + *(USHORT *)((unsigned char *)child_a + 0x02) - 0x48;
    *(UCHAR *)((unsigned char *)child_b + 0x43) = 1;
    *(void **)((unsigned char *)child_b + 0xb8) =
        (unsigned char *)child_b + *(USHORT *)((unsigned char *)child_b + 0x02) - 0x48;
    IofCompleteRequest(child_a, 0);
    if (*(ULONG *)((unsigned char *)master + 0x18) != 1 ||
        associated_completion_count)
        return (NTSTATUS)0xc000000bL;
    IofCompleteRequest(master, 0);
    if (*(ULONG *)((unsigned char *)master + 0x18) != 1 ||
        associated_completion_count)
        return (NTSTATUS)0xc000000cL;
    IofCompleteRequest(child_b, 0);
    if (associated_completion_count != 1)
        return (NTSTATUS)0xc000000dL;
    if (*(ULONG *)((unsigned char *)master + 0x18) != 0)
        return (NTSTATUS)0xc000001dL;
    IoFreeIrp(master);

    prepare_associated_master(&master);
    child_a = IoMakeAssociatedIrp(master, 1);
    child_b = IoMakeAssociatedIrp(master, 1);
    if (!master || !child_a || !child_b)
        return (NTSTATUS)0xc000000eL;
    *(UCHAR *)((unsigned char *)child_a + 0x43) = 1;
    *(void **)((unsigned char *)child_a + 0xb8) =
        (unsigned char *)child_a + *(USHORT *)((unsigned char *)child_a + 0x02) - 0x48;
    *(UCHAR *)((unsigned char *)child_b + 0x43) = 1;
    *(void **)((unsigned char *)child_b + 0xb8) =
        (unsigned char *)child_b + *(USHORT *)((unsigned char *)child_b + 0x02) - 0x48;
    IofCompleteRequest(child_a, 0);
    IofCompleteRequest(child_b, 0);
    if (associated_completion_count != 1 ||
        *(ULONG *)((unsigned char *)master + 0x18) != 0)
        return (NTSTATUS)0xc000000fL;
    IofCompleteRequest(master, 0);
    if (associated_completion_count != 2 ||
        *(ULONG *)((unsigned char *)master + 0x18) != 0)
        return (NTSTATUS)0xc0000019L;
    IoFreeIrp(master);

    *(ULONG *)(buffered_device + 0x30) = 4;
    *(UCHAR *)(buffered_device + 0x4c) = 1;
    buffered_irp = IoBuildSynchronousFsdRequest(
        4, buffered_device, buffered_input, sizeof(buffered_input),
        0, 0, 0);
    if (!buffered_irp ||
        (*(ULONG *)((unsigned char *)buffered_irp + 0x10) & 0x30) != 0x30 ||
        *(void **)((unsigned char *)buffered_irp + 0x70) != 0 ||
        (system_buffer = *(void **)((unsigned char *)buffered_irp + 0x18)) == 0 ||
        *(unsigned char *)system_buffer != buffered_input[0])
        return (NTSTATUS)0xc000001eL;
    IoFreeIrp(buffered_irp);
    {
        static const UCHAR no_buffer_majors[] = {9, 16, 22, 27};
        long long ignored_offset = 0x11223344;

        for (unsigned int index = 0; index < sizeof(no_buffer_majors); ++index) {
            unsigned char *no_buffer_irp = IoBuildSynchronousFsdRequest(
                no_buffer_majors[index], buffered_device, (void *)1, 32,
                &ignored_offset, 0, 0);
            unsigned char *stack;

            if (!no_buffer_irp)
                return (NTSTATUS)0xc0010046L;
            stack = *(unsigned char **)(no_buffer_irp + 0xb8) - 0x48;
            if (stack[0] != no_buffer_majors[index] ||
                *(ULONG *)(stack + 8) || *(long long *)(stack + 0x10) ||
                *(void **)(stack + 0x28) ||
                *(void **)(no_buffer_irp + 0x70) ||
                *(void **)(no_buffer_irp + 0x18)) {
                IoFreeIrp(no_buffer_irp);
                return (NTSTATUS)0xc0010047L;
            }
            IoFreeIrp(no_buffer_irp);
        }
    }

    {
        static const ULONG completion_status[] = {
            0, 0x80000005UL, 0x80000016UL, 0xc000000dUL,
        };

        for (unsigned int index = 0; index < 4; ++index) {
            unsigned char *request;
            unsigned char completion_event[0x18] __attribute__((aligned(8)));
            long long no_wait = 0;
            UCHAR first = index < 2 ? 0xa1 : 0;
            UCHAR second = index < 2 ? 0xb2 : 0;

            for (unsigned int byte = 0; byte < sizeof(buffered_output); ++byte)
                buffered_output[byte] = 0;
            KeInitializeEvent(completion_event, 0, 0);
            *(ULONG *)iosb = 0x103;
            request = IoBuildSynchronousFsdRequest(
                3, buffered_device, buffered_output, sizeof(buffered_output),
                0, completion_event, iosb);
            if (!request || (*(ULONG *)(request + 0x10) & 0x70) != 0x70 ||
                *(void **)(request + 0x70) != buffered_output ||
                !(system_buffer = *(void **)(request + 0x18)))
                return (NTSTATUS)0xc000001fL;
            ((unsigned char *)system_buffer)[0] = 0xa1;
            ((unsigned char *)system_buffer)[1] = 0xb2;
            *(ULONG *)(request + 0x30) = completion_status[index];
            *(unsigned long long *)(request + 0x38) = 2;
            *(UCHAR *)(request + 0x43) = 1;
            *(void **)(request + 0xb8) =
                request + *(USHORT *)(request + 0x02) - 0x48;
            IofCompleteRequest(request, 0);
            if (buffered_output[0] != first || buffered_output[1] != second ||
                KeWaitForSingleObject(completion_event, 0, 0, 0, &no_wait) ||
                *(ULONG *)iosb != completion_status[index] ||
                *(unsigned long long *)(iosb + 8) != 2)
                return (NTSTATUS)0xc0000020L;
        }
    }

    *(ULONG *)(buffered_device + 0x30) = 0x10;
    buffered_irp = IoBuildSynchronousFsdRequest(
        4, buffered_device, payload, sizeof(payload), 0, 0, 0);
    if (!buffered_irp ||
        *(void **)((unsigned char *)buffered_irp + 0x70) != 0 ||
        !(direct_mdl = *(void **)((unsigned char *)buffered_irp + 0x08)) ||
        (*(USHORT *)((unsigned char *)direct_mdl + 0x0a) & 0x0002) == 0)
        return (NTSTATUS)0xc0000021L;
    *(ULONG *)((unsigned char *)buffered_irp + 0x30) = 0;
    *(unsigned long long *)((unsigned char *)buffered_irp + 0x38) =
        sizeof(payload);
    *(UCHAR *)((unsigned char *)buffered_irp + 0x43) = 1;
    *(void **)((unsigned char *)buffered_irp + 0xb8) =
        (unsigned char *)buffered_irp +
        *(USHORT *)((unsigned char *)buffered_irp + 0x02) - 0x48;
    {
        unsigned char *stack = *(unsigned char **)((unsigned char *)buffered_irp + 0xb8);

        *(void **)(stack + 0x38) = retain_fsd_request;
        stack[3] = 0x40;
    }
    IofCompleteRequest(buffered_irp, 0);
    if (*(void **)((unsigned char *)buffered_irp + 8) != direct_mdl ||
        !(*(USHORT *)((unsigned char *)direct_mdl + 0x0a) & 0x0002))
        return (NTSTATUS)0xc0000022L;
    {
        unsigned char completion_event[0x18] __attribute__((aligned(8)));
        long long no_wait = 0;

        KeInitializeEvent(completion_event, 0, 0);
        *(ULONG *)iosb = 0x103;
        *(void **)((unsigned char *)buffered_irp + 0x48) = iosb;
        *(void **)((unsigned char *)buffered_irp + 0x50) = completion_event;
        IofCompleteRequest(buffered_irp, 0);
        if (KeWaitForSingleObject(completion_event, 0, 0, 0, &no_wait) ||
            *(ULONG *)iosb || *(unsigned long long *)(iosb + 8) != sizeof(payload))
            return (NTSTATUS)0xc001004cL;
    }
    *(void (**)(void *))((unsigned char *)driver_object + 0x68) = unload;
    return 0;
}
