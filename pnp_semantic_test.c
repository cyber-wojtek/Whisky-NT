typedef unsigned char UCHAR;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long long ULONG_PTR;
typedef long NTSTATUS;

#define NULL ((void *)0)
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000dL)
#define STATUS_NO_SUCH_DEVICE ((NTSTATUS)0xc000000eL)
#define STATUS_INVALID_PARAMETER_1 ((NTSTATUS)0xc00000efL)
#define STATUS_INVALID_PARAMETER_8 ((NTSTATUS)0xc00000f6L)
#define STATUS_OBJECT_NAME_INVALID ((NTSTATUS)0xc0000033L)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034L)
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xc0000035L)
#define STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xc0000010L)
#define MAXIMUM_ALLOWED 0x02000000UL

void *memset(void *destination, int value, unsigned long long size)
{
    unsigned char *bytes = destination;

    for (unsigned long long index = 0; index < size; ++index)
        bytes[index] = (unsigned char)value;
    return destination;
}

void *memcpy(void *destination, const void *source,
             unsigned long long size)
{
    unsigned char *to = destination;
    const unsigned char *from = source;

    for (unsigned long long index = 0; index < size; ++index)
        to[index] = from[index];
    return destination;
}

int memcmp(const void *left, const void *right, unsigned long long size)
{
    const unsigned char *a = left;
    const unsigned char *b = right;

    for (unsigned long long index = 0; index < size; ++index)
        if (a[index] != b[index])
            return a[index] < b[index] ? -1 : 1;
    return 0;
}

typedef NTSTATUS (*notification_callback)(void *notification, void *context);
static volatile unsigned long callback_count;
static volatile unsigned long arrival_count;
static volatile unsigned long removal_count;
static volatile unsigned long target_change_count;
static volatile unsigned long target_callback_errors;
static void *target_completion_thread;
static unsigned char target_completion_event[0x18] __attribute__((aligned(8)));
static void *target_pdo;
static void *target_fdo;
static void *target_file_object;
static void *target_notification_entry;
static void *deferred_close_file;
static void *deferred_close_thread;
static unsigned char deferred_close_event[0x18] __attribute__((aligned(8)));
static void *stop_pdo;
static void *self_registration;
static NTSTATUS self_unregister_status;
static UCHAR unregister_from_callback;
#ifdef WHISKY_PNP_TEST_UNREGISTER_EX
__declspec(dllimport) NTSTATUS IoUnregisterPlugPlayNotificationEx(void *entry);
#define unregister_test_callback IoUnregisterPlugPlayNotificationEx
#else
#define unregister_test_callback IoUnregisterPlugPlayNotification
#endif
static void *later_registration;
static NTSTATUS later_unregister_status;
static NTSTATUS removal_namespace_status;
static UCHAR verify_removal_namespace;
static UCHAR verify_arrival_prefix;
static UCHAR arrival_prefix_matches;
static unsigned char interface_delivery[0x18] __attribute__((aligned(8)));

__declspec(dllimport) NTSTATUS IoRegisterPlugPlayNotification(
    ULONG event_category, ULONG event_flags, void *category_data,
    void *driver_object, notification_callback callback, void *context,
    void **notification_entry);
__declspec(dllimport) NTSTATUS IoUnregisterPlugPlayNotification(
    void *notification_entry);
struct unicode_string {
    USHORT length;
    USHORT maximum_length;
    const USHORT *buffer;
};

struct driver_object_layout {
    unsigned char reserved0[0x30];
    void *driver_extension;
    struct unicode_string driver_name;
};

struct driver_extension_layout {
    unsigned char reserved0[0x18];
    struct unicode_string service_key_name;
};

__declspec(dllimport) NTSTATUS IoDeleteSymbolicLink(
    struct unicode_string *name);
__declspec(dllimport) NTSTATUS IoCreateSymbolicLink(
    struct unicode_string *name, struct unicode_string *target);
__declspec(dllimport) NTSTATUS IoCreateDevice(
    void *driver, ULONG extension_size, struct unicode_string *name,
    ULONG device_type, ULONG characteristics, UCHAR exclusive,
    void **device);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(
    void *source, void *target);
__declspec(dllimport) void IoDetachDevice(void *target);
__declspec(dllimport) NTSTATUS IoReportDetectedDevice(
    void *driver, ULONG legacy_bus_type, ULONG bus_number, ULONG slot_number,
    void *resource_list, void *resource_requirements, UCHAR resource_assigned,
    void **device);
__declspec(dllimport) void IoDeleteDevice(void *device);
__declspec(dllimport) NTSTATUS IoRegisterDeviceInterface(
    void *pdo, const void *interface_class, struct unicode_string *reference,
    struct unicode_string *symbolic_link);
__declspec(dllimport) NTSTATUS IoSetDeviceInterfaceState(
    struct unicode_string *symbolic_link, UCHAR enable);
__declspec(dllimport) NTSTATUS IoGetDeviceInterfaces(
    const void *interface_class, void *pdo, ULONG flags,
    unsigned short **symbolic_links);
__declspec(dllimport) NTSTATUS IoGetDeviceObjectPointer(
    struct unicode_string *name, ULONG desired_access, void **file,
    void **device);
__declspec(dllimport) NTSTATUS IoReportTargetDeviceChange(
    void *device, const void *notification);
__declspec(dllimport) NTSTATUS IoReportTargetDeviceChangeAsynchronous(
    void *device, const void *notification, void (*callback)(void *),
    void *context);
__declspec(dllimport) void *ExAllocatePoolWithTag(ULONG pool_type,
                                                   unsigned long long size,
                                                   ULONG tag);
__declspec(dllimport) void ObDereferenceObject(void *object);
__declspec(dllimport) void ObDereferenceObjectDeferDelete(void *object);
__declspec(dllimport) void ObfReferenceObject(void *object);
__declspec(dllimport) void IofCompleteRequest(void *irp, UCHAR boost);
struct query_table {
    void *query_routine;
    ULONG flags;
    ULONG padding0;
    unsigned short *name;
    void *entry_context;
    ULONG default_type;
    ULONG padding1;
    void *default_data;
    ULONG default_length;
    ULONG padding2;
};
__declspec(dllimport) NTSTATUS RtlQueryRegistryValuesEx(
    ULONG relative_to, unsigned short *path, struct query_table *table,
    void *context);
__declspec(dllimport) void RtlFreeUnicodeString(struct unicode_string *string);
__declspec(dllimport) void ExFreePool(void *allocation);
__declspec(dllimport) void RtlMapGenericMask(ULONG *access_mask,
                                              const ULONG mapping[4]);
__declspec(dllimport) void SeCaptureSubjectContext(void *subject_context);
__declspec(dllimport) void SeReleaseSubjectContext(void *subject_context);
__declspec(dllimport) UCHAR SeAccessCheck(
    void *security_descriptor, void *subject_context, UCHAR subject_locked,
    ULONG desired_access, ULONG previously_granted, void *privileges,
    const ULONG mapping[4], UCHAR access_mode, ULONG *granted_access,
    NTSTATUS *access_status);
struct luid_and_attributes {
    ULONG low_part;
    long high_part;
    ULONG attributes;
};
struct privilege_set {
    ULONG privilege_count;
    ULONG control;
    struct luid_and_attributes privileges[1];
};
struct token_privileges {
    ULONG count;
    struct luid_and_attributes entries[2];
};
__declspec(dllimport) void SeFreePrivileges(struct privilege_set *used);
__declspec(dllimport) NTSTATUS ZwOpenProcessTokenEx(
    void *process, ULONG access, ULONG attributes, void **handle);
__declspec(dllimport) NTSTATUS ZwAdjustPrivilegesToken(
    void *token, UCHAR disable_all, const struct token_privileges *state,
    ULONG length, struct token_privileges *previous, ULONG *required);
__declspec(dllimport) NTSTATUS ZwClose(void *handle);
__declspec(dllimport) UCHAR SePrivilegeCheck(
    struct privilege_set *required,
    void *subject_context, UCHAR access_mode);
__declspec(dllimport) UCHAR SeSinglePrivilegeCheck(
    unsigned long long privilege_value, UCHAR access_mode);
__declspec(dllimport) void SeLockSubjectContext(void *subject_context);
__declspec(dllimport) void SeUnlockSubjectContext(void *subject_context);
__declspec(dllimport) void KeInitializeEvent(void *event, ULONG type,
                                             UCHAR state);
__declspec(dllimport) long KeSetEvent(void *event, long increment, UCHAR wait);
__declspec(dllimport) void *KeGetCurrentThread(void);
__declspec(dllimport) UCHAR KeGetCurrentIrql(void);
__declspec(dllimport) UCHAR KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(UCHAR previous);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *event, ULONG reason, UCHAR mode, UCHAR alertable,
    const long long *timeout);

static NTSTATUS callback(void *notification, void *context)
{
    unsigned char *event = notification;

    ++callback_count;
    if (event && event[4] == 0x04) {
        ++arrival_count;
        if (verify_arrival_prefix) {
            struct unicode_string *name =
                *(struct unicode_string **)(event + 0x28);

            arrival_prefix_matches = name && name->buffer &&
                name->length >= 4 * sizeof(USHORT) &&
                name->buffer[0] == '\\' && name->buffer[1] == '\\' &&
                name->buffer[2] == '?' && name->buffer[3] == '\\';
        }
    }
    if (event && event[4] == 0x05) {
        ++removal_count;
        if (verify_removal_namespace) {
            static const USHORT target_buffer[] = L"\\Device";
            struct unicode_string target = {
                sizeof(target_buffer) - sizeof(USHORT),
                sizeof(target_buffer), target_buffer
            };
            struct unicode_string *name =
                *(struct unicode_string **)(event + 0x28);

            removal_namespace_status = IoCreateSymbolicLink(name, &target);
            if (removal_namespace_status == STATUS_SUCCESS)
                removal_namespace_status = IoDeleteSymbolicLink(name);
        }
    }
    if (unregister_from_callback) {
        unregister_from_callback = 0;
        self_unregister_status = unregister_test_callback(
            self_registration);
    }
    if (context && later_registration) {
        later_unregister_status = IoUnregisterPlugPlayNotification(
            later_registration);
        later_registration = NULL;
    }
    KeSetEvent(interface_delivery, 0, 0);
    return STATUS_SUCCESS;
}

struct target_custom_notification {
    USHORT version;
    USHORT size;
    ULONG event[4];
    void *file_object;
    long name_buffer_offset;
    ULONG payload;
};

static NTSTATUS target_callback(void *notification, void *context)
{
    struct target_custom_notification *custom = notification;

    if (custom->file_object != context || custom->payload != 0x76ab98efUL ||
        custom->name_buffer_offset != -1 || KeGetCurrentIrql())
        ++target_callback_errors;
    ++target_change_count;
    return (NTSTATUS)0xc0000001L;
}

static void target_complete(void *context)
{
    if (KeGetCurrentIrql() || context != target_completion_event)
        ++target_callback_errors;
    target_completion_thread = KeGetCurrentThread();
    KeSetEvent(target_completion_event, 0, 0);
}

static NTSTATUS check_asynchronous_target_change(
    void *pdo, struct target_custom_notification *notification, UCHAR dispatch)
{
    const long long limit = -20000000;
    void *caller = KeGetCurrentThread();
    ULONG received = target_change_count;
    UCHAR previous = 0;
    NTSTATUS status;

    KeInitializeEvent(target_completion_event, 0, 0);
    target_completion_thread = NULL;
    if (dispatch)
        previous = KeRaiseIrqlToDpcLevel();
    status = IoReportTargetDeviceChangeAsynchronous(
        pdo, notification, target_complete, target_completion_event);
    notification->payload = 0;
    if (dispatch)
        KeLowerIrql(previous);
    if (status != (dispatch ? (NTSTATUS)0x103L : STATUS_SUCCESS))
        return (NTSTATUS)0xc0010069L;
    status = KeWaitForSingleObject(target_completion_event, 0, 0, 0, &limit);
    notification->payload = 0x76ab98efUL;
    if (status || target_change_count != received + 1 || target_callback_errors ||
        !target_completion_thread || target_completion_thread == caller)
        return (NTSTATUS)0xc001006aL;
    return STATUS_SUCCESS;
}

static NTSTATUS target_dispatch(void *device, void *irp)
{
    unsigned char *stack = *(unsigned char **)((unsigned char *)irp + 0xb8);
    unsigned char major = stack[0];
    unsigned char minor = stack[1];

    (void)device;
    if (major == 2) { /* IRP_MJ_CLOSE */
        void *file = *(void **)(stack + 0x30);
        void *watched = __atomic_load_n(&deferred_close_file, __ATOMIC_ACQUIRE);

        *(NTSTATUS *)((unsigned char *)irp + 0x30) = STATUS_SUCCESS;
        IofCompleteRequest(irp, 0);
        if (watched && file == watched) {
            deferred_close_thread = KeGetCurrentThread();
            KeSetEvent(deferred_close_event, 0, 0);
        }
        return STATUS_SUCCESS;
    }
    if (major == 0x1b && minor == 0x07 && *(ULONG *)(stack + 0x08) == 4) {
        struct {
            ULONG count;
            ULONG reserved;
            void *objects[1];
        } *relations = ExAllocatePoolWithTag(0x200, sizeof(*relations),
                                              0x7254506e);
        if (!relations)
            return (NTSTATUS)0xc000009aL;
        relations->count = 1;
        relations->reserved = 0;
        relations->objects[0] = target_pdo;
        /* DEVICE_RELATIONS transfers one object reference to the caller. */
        ObfReferenceObject(target_pdo);
        *(unsigned long long *)((unsigned char *)irp + 0x38) =
            (unsigned long long)(ULONG_PTR)relations;
        *(NTSTATUS *)((unsigned char *)irp + 0x30) = STATUS_SUCCESS;
        IofCompleteRequest(irp, 0);
        return STATUS_SUCCESS;
    }
    *(NTSTATUS *)((unsigned char *)irp + 0x30) =
        major == 0 ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST;
    IofCompleteRequest(irp, 0);
    return STATUS_SUCCESS;
}

static NTSTATUS check_deferred_file_close(struct unicode_string *name)
{
    const long long poll = 0, limit = -20000000;
    void *device, *file;
    void *caller = KeGetCurrentThread();
    NTSTATUS status = IoGetDeviceObjectPointer(name, 0x80, &file, &device);

    if (status || !file || !device)
        return (NTSTATUS)0xc0010066L;
    KeInitializeEvent(deferred_close_event, 0, 0);
    deferred_close_thread = NULL;
    __atomic_store_n(&deferred_close_file, file, __ATOMIC_RELEASE);
    ObfReferenceObject(file);
    ObDereferenceObjectDeferDelete(file);
    status = KeWaitForSingleObject(deferred_close_event, 0, 0, 0, &poll);
    if (status != (NTSTATUS)0x102L) {
        __atomic_store_n(&deferred_close_file, NULL, __ATOMIC_RELEASE);
        return (NTSTATUS)0xc0010067L;
    }
    ObDereferenceObjectDeferDelete(file);
    status = KeWaitForSingleObject(deferred_close_event, 0, 0, 0, &limit);
    __atomic_store_n(&deferred_close_file, NULL, __ATOMIC_RELEASE);
    if (status || !deferred_close_thread || deferred_close_thread == caller)
        return (NTSTATUS)0xc0010068L;
    return STATUS_SUCCESS;
}

static NTSTATUS wait_interface_delivery(void)
{
    const long long limit = -20000000;

    return KeWaitForSingleObject(interface_delivery, 0, 0, 0, &limit);
}

static NTSTATUS verify_used_privileges(void *descriptor, void *subject,
                                       const ULONG mapping[4])
{
    const ULONG access = 0x01080000UL;
    struct token_privileges request = {2, {{8, 0, 2}, {9, 0, 2}}};
    struct token_privileges previous = {};
    struct privilege_set *used = NULL;
    NTSTATUS access_status;
    ULONG granted, length;
    void *token = NULL;
    NTSTATUS status = (NTSTATUS)0xc001005aL;

    if (ZwOpenProcessTokenEx((void *)-1, 0x28, 0x200, &token) || !token)
        return status;
    if (ZwAdjustPrivilegesToken(token, 0, &request, 4, &previous, &length) !=
            (NTSTATUS)0xc0000023L || length != sizeof(previous) ||
        SeSinglePrivilegeCheck(8, 1) || SeSinglePrivilegeCheck(9, 1))
        goto close;
    if (ZwAdjustPrivilegesToken(token, 0, &request, sizeof(previous),
                                &previous, &length))
        goto close;
    if (previous.count == 2 && previous.entries[0].low_part == 8 &&
        previous.entries[1].low_part == 9 &&
        !previous.entries[0].attributes && !previous.entries[1].attributes &&
        SeAccessCheck(descriptor, subject, 0, access, 0, &used, mapping, 1,
                      &granted, &access_status) &&
        granted == access && !access_status && used &&
        used->privilege_count == 2 && !used->control) {
        const struct luid_and_attributes *entries = (const void *)
            ((const UCHAR *)used + 2 * sizeof(ULONG));

        if (entries[0].low_part == 8 && entries[1].low_part == 9 &&
            entries[0].attributes == 0x80000000UL &&
            entries[1].attributes == 0x80000000UL)
            status = STATUS_SUCCESS;
    }
    if (used)
        SeFreePrivileges(used);
    if (ZwAdjustPrivilegesToken(token, 0, &previous, 0, NULL, NULL) ||
        SeSinglePrivilegeCheck(8, 1) || SeSinglePrivilegeCheck(9, 1))
        status = (NTSTATUS)0xc001005bL;
close:
    if (ZwClose(token))
        status = (NTSTATUS)0xc001005cL;
    return status;
}

static volatile unsigned long long force_base_relocation =
    (unsigned long long)(void *)&callback;
static void *previous_registration;
static void *unload_registration;
static NTSTATUS unload_status;
static ULONG interface_class[4] = {0xebf1239c, 0x4a76ea33, 0xfc192a91, 0xa41735ce};
static ULONG rundown_class[4] = {0x21cfeb43, 0x4138e61d, 0xb2e784ca, 0x5ac5bb93};
static unsigned char rundown_entered[0x18] __attribute__((aligned(8)));
static unsigned char rundown_unregistering[0x18] __attribute__((aligned(8)));
static unsigned char rundown_delay[0x18] __attribute__((aligned(8)));
static unsigned char replay_entered[0x18] __attribute__((aligned(8)));
static unsigned char replay_registering[0x18] __attribute__((aligned(8)));
static unsigned char replay_registered[0x18] __attribute__((aligned(8)));
static unsigned char replay_removed[0x18] __attribute__((aligned(8)));
static void *rundown_subscription;
static void *replay_gate_subscription;
static void *rundown_pdo;
static struct unicode_string rundown_name;
static volatile long rundown_callback_finished;
static volatile long rundown_callback_status;
static long replay_gate_status;
static unsigned long replay_arrivals;
static unsigned long replay_removals;
static unsigned long replay_other_events;
static unsigned long replay_last_event;
static unsigned long replay_expected_arrivals;
static void *rundown_audit_id;
static void *stop_subscription;
static unsigned char stop_entered[0x18] __attribute__((aligned(8)));
static unsigned char stop_delay[0x18] __attribute__((aligned(8)));
static long stop_callback_status;
static long stop_unload_status;

static void *capture_audit_id(void)
{
    struct {
        void *client_token;
        ULONG impersonation_level;
        ULONG padding;
        void *primary_token;
        void *process_audit_id;
    } subject;
    void *id;

    SeCaptureSubjectContext(&subject);
    id = subject.process_audit_id;
    SeReleaseSubjectContext(&subject);
    if (subject.primary_token || subject.client_token ||
        id != subject.process_audit_id)
        return NULL;
    return id;
}

static NTSTATUS rundown_callback(void *notification, void *context)
{
    const long long limit = -20000000;
    const long long overlap = -500000;
    const unsigned long long pattern = 0x506e5043616c6c21ULL;
    unsigned long long recovered;

    (void)notification;
    (void)context;
    __asm__ volatile("movq %0, %%xmm6" : : "r"(pattern) : "xmm6");
    if (!capture_audit_id() || capture_audit_id() == rundown_audit_id)
        return STATUS_INVALID_PARAMETER;
    KeSetEvent(rundown_entered, 0, 0);
    rundown_callback_status = KeWaitForSingleObject(
        rundown_unregistering, 0, 0, 0, &limit);
    if (!rundown_callback_status)
        rundown_callback_status = KeWaitForSingleObject(
            rundown_delay, 0, 0, 0, &overlap);
    __asm__ volatile("movq %%xmm6, %0" : "=r"(recovered));
    if (recovered != pattern)
        rundown_callback_status = STATUS_INVALID_PARAMETER;
    __atomic_store_n(&rundown_callback_finished, 1, __ATOMIC_RELEASE);
    return STATUS_SUCCESS;
}

static NTSTATUS replay_gate_callback(void *notification, void *context)
{
    const long long limit = -20000000;
    const long long overlap = -500000;

    (void)context;
    if (((unsigned char *)notification)[4] != 0x04)
        return STATUS_SUCCESS;
    KeSetEvent(replay_entered, 0, 0);
    replay_gate_status = KeWaitForSingleObject(
        replay_registering, 0, 0, 0, &limit);
    if (!replay_gate_status)
        replay_gate_status = KeWaitForSingleObject(
            rundown_delay, 0, 0, 0, &overlap);
    return STATUS_SUCCESS;
}

static NTSTATUS replay_observer(void *notification, void *context)
{
    unsigned char event = ((unsigned char *)notification)[4];

    (void)context;
    __atomic_store_n(&replay_last_event, event, __ATOMIC_RELEASE);
    if (event == 0x04)
        __atomic_add_fetch(&replay_arrivals, 1, __ATOMIC_ACQ_REL);
    else if (event == 0x05) {
        __atomic_add_fetch(&replay_removals, 1, __ATOMIC_ACQ_REL);
        KeSetEvent(replay_removed, 0, 0);
    } else
        __atomic_add_fetch(&replay_other_events, 1, __ATOMIC_ACQ_REL);
    return STATUS_SUCCESS;
}

static NTSTATUS stop_callback(void *notification, void *context)
{
    const long long delay = -1000000;

    (void)notification;
    (void)context;
    KeSetEvent(stop_entered, 0, 0);
    __atomic_store_n(&stop_callback_status,
        KeWaitForSingleObject(stop_delay, 0, 0, 0, &delay),
        __ATOMIC_RELEASE);
    return STATUS_SUCCESS;
}

static void stop_driver_unload(void *driver)
{
    (void)driver;
    if (target_notification_entry) {
        IoUnregisterPlugPlayNotification(target_notification_entry);
        target_notification_entry = NULL;
    }
    if (target_file_object) {
        ObDereferenceObject(target_file_object);
        target_file_object = NULL;
    }
    if (target_fdo) {
        IoDetachDevice(target_pdo);
        IoDeleteDevice(target_fdo);
        target_fdo = NULL;
    }
    if (stop_pdo) {
        IoDeleteDevice(stop_pdo);
        stop_pdo = NULL;
    }
    if (__atomic_load_n(&stop_callback_status, __ATOMIC_ACQUIRE) != 0x102)
        return;
    stop_unload_status = IoUnregisterPlugPlayNotification(stop_subscription);
}

static NTSTATUS rundown_fixture(void *driver, USHORT role)
{
    const long long limit = -20000000;
    NTSTATUS status;

    switch (role) {
    case 'S': {
        void *pdo = NULL;
        struct unicode_string name = {};

        KeInitializeEvent(stop_entered, 0, 0);
        KeInitializeEvent(stop_delay, 0, 0);
        stop_callback_status = stop_unload_status = STATUS_INVALID_PARAMETER;
        status = IoReportDetectedDevice(driver, 0, 0, 4, NULL, NULL, 0, &pdo);
        stop_pdo = pdo;
        if (status >= 0)
            status = IoRegisterDeviceInterface(pdo, rundown_class, NULL, &name);
        if (status >= 0)
            status = IoRegisterPlugPlayNotification(
                2, 0, rundown_class, driver, stop_callback, NULL,
                &stop_subscription);
        if (status >= 0) {
            NTSTATUS enable_status = IoSetDeviceInterfaceState(&name, 1);

            if (enable_status == (NTSTATUS)0x40000000L) {
                IoSetDeviceInterfaceState(&name, 0);
                enable_status = IoSetDeviceInterfaceState(&name, 1);
            }
            status = enable_status;
        }
        if (status >= 0)
            status = KeWaitForSingleObject(stop_entered, 0, 0, 0, &limit);
        if (name.buffer)
            RtlFreeUnicodeString(&name);
        if (status >= 0)
            *(void (**)(void *))((unsigned char *)driver + 0x68) =
                stop_driver_unload;
        return status;
    }
    case 'V':
        return stop_unload_status ? (NTSTATUS)0xc0010055L : STATUS_SUCCESS;
    case 'P':
        rundown_audit_id = capture_audit_id();
        if (!rundown_audit_id)
            return (NTSTATUS)0xc0010053L;
        KeInitializeEvent(rundown_entered, 0, 0);
        KeInitializeEvent(rundown_unregistering, 0, 0);
        KeInitializeEvent(rundown_delay, 0, 0);
        KeInitializeEvent(replay_entered, 0, 0);
        KeInitializeEvent(replay_registering, 0, 0);
        KeInitializeEvent(replay_registered, 0, 0);
        KeInitializeEvent(replay_removed, 0, 0);
        __atomic_store_n(&replay_arrivals, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&replay_removals, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&replay_other_events, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&replay_last_event, 0, __ATOMIC_RELEASE);
        status = IoReportDetectedDevice(driver, 0, 0, 3, NULL, NULL, 0,
                                        &rundown_pdo);
        if (status)
            return status;
        status = IoRegisterDeviceInterface(rundown_pdo, rundown_class, NULL,
                                           &rundown_name);
        if (!status)
            status = IoRegisterPlugPlayNotification(
                2, 0, rundown_class, driver, rundown_callback, NULL,
                &rundown_subscription);
        if (!status)
            status = IoRegisterPlugPlayNotification(
                2, 0, rundown_class, driver, replay_gate_callback, NULL,
                &replay_gate_subscription);
        if (status) {
            if (rundown_subscription)
                IoUnregisterPlugPlayNotification(rundown_subscription);
            IoDeleteDevice(rundown_pdo);
            if (rundown_name.buffer)
                RtlFreeUnicodeString(&rundown_name);
        }
        return status;
    case 'D':
        if (capture_audit_id() != rundown_audit_id)
            return (NTSTATUS)0xc0010054L;
        status = IoSetDeviceInterfaceState(&rundown_name, 1);
        if (!status)
            status = KeWaitForSingleObject(
                replay_registered, 0, 0, 0, &limit);
        IoDeleteDevice(rundown_pdo);
        RtlFreeUnicodeString(&rundown_name);
        return status;
    case 'U': {
        void *observer = NULL;
        unsigned short *existing_interfaces = NULL;

        status = KeWaitForSingleObject(rundown_entered, 0, 0, 0, &limit);
        if (status)
            return (NTSTATUS)0xc0010033L;
        KeSetEvent(rundown_unregistering, 0, 0);
        status = unregister_test_callback(rundown_subscription);
        if (status ||
            !__atomic_load_n(&rundown_callback_finished, __ATOMIC_ACQUIRE) ||
            rundown_callback_status != 0x102)
            return (NTSTATUS)0xc0010034L;
        status = KeWaitForSingleObject(replay_entered, 0, 0, 0, &limit);
        if (status)
            return (NTSTATUS)0xc0010046L;
        KeSetEvent(replay_registering, 0, 0);
        status = IoGetDeviceInterfaces(rundown_class, NULL, 0,
                                       &existing_interfaces);
        if (status || !existing_interfaces)
            return (NTSTATUS)(0xc0010460L | (status & 0xff));
        replay_expected_arrivals = 0;
        for (unsigned long offset = 0; existing_interfaces[offset]; ) {
            ++replay_expected_arrivals;
            while (existing_interfaces[offset])
                ++offset;
            ++offset;
        }
        ExFreePool(existing_interfaces);
        status = IoRegisterPlugPlayNotification(
            2, 1, rundown_class, driver, replay_observer, NULL, &observer);
        if (status)
            return (NTSTATUS)(0xc0010470L | (status & 0xff));
        if (!observer) {
            KeSetEvent(replay_registered, 0, 0);
            return (NTSTATUS)0xc0010471L;
        }
        if (!replay_expected_arrivals ||
            __atomic_load_n(&replay_arrivals, __ATOMIC_ACQUIRE) !=
                replay_expected_arrivals) {
            KeSetEvent(replay_registered, 0, 0);
            return (NTSTATUS)(0xc0012000L |
                ((__atomic_load_n(&replay_arrivals, __ATOMIC_ACQUIRE) &
                  0x3f) << 8) |
                ((__atomic_load_n(&replay_other_events, __ATOMIC_ACQUIRE) &
                  0xf) << 4) |
                (__atomic_load_n(&replay_last_event, __ATOMIC_ACQUIRE) &
                 0xf));
        }
        if (replay_removals) {
            KeSetEvent(replay_registered, 0, 0);
            return (NTSTATUS)0xc0010473L;
        }
        KeSetEvent(replay_registered, 0, 0);
        NTSTATUS removal_wait_status = KeWaitForSingleObject(
            replay_removed, 0, 0, 0, &limit);
        status = IoUnregisterPlugPlayNotification(observer);
        if (status)
            return (NTSTATUS)(0xc0010480L | (status & 0xff));
        if (removal_wait_status)
            return (NTSTATUS)0xc0010481L;
        if (__atomic_load_n(&replay_arrivals, __ATOMIC_ACQUIRE) !=
            replay_expected_arrivals)
            return (NTSTATUS)0xc0010482L;
        if (__atomic_load_n(&replay_removals, __ATOMIC_ACQUIRE) != 1)
            return (NTSTATUS)0xc0010483L;
        if (replay_gate_status != 0x102)
            return (NTSTATUS)0xc0010484L;
        return IoUnregisterPlugPlayNotification(replay_gate_subscription);
    }
    default:
        return STATUS_INVALID_PARAMETER;
    }
}

static const USHORT link_buffer[] = {
    '\\', 'W', 'h', 'i', 's', 'k', 'y', 'P', 'n', 'p', 'L', 'i', 'n', 'k'
};

static void DriverUnload(void *driver)
{
    unsigned char event[0x18] __attribute__((aligned(8)));
    const long long timeout = -10000;
    unsigned long long register_value = 0x72657461696e6564ULL;
    unsigned long long recovered;

    (void)driver;
    KeInitializeEvent(event, 0, 0);
    __asm__ volatile("movq %0, %%xmm6" : : "r"(register_value) : "xmm6");
    unload_status = KeWaitForSingleObject(event, 0, 0, 0, &timeout);
    __asm__ volatile("movq %%xmm6, %0" : "=r"(recovered));
    if (unload_status == 0x102 && recovered == register_value)
        unload_status = IoUnregisterPlugPlayNotification(unload_registration);
    else
        unload_status = STATUS_INVALID_PARAMETER;
}

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    struct driver_object_layout *driver = driver_object;
    struct driver_extension_layout *extension = driver->driver_extension;
    struct unicode_string *service_path = registry_path;
    void *entry = (void *)(unsigned long long)0xfeedface;
    struct unicode_string link = {
        sizeof(link_buffer), sizeof(link_buffer), link_buffer
    };
    NTSTATUS expected_delete_status = previous_registration
        ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_SUCCESS;
    struct unicode_string symbolic_name = {0};
    struct unicode_string missing_name = {0};
    const USHORT missing_path[] = {
        '\\', '?', '?', '\\', 'W', 'h', 'i', 's', 'k', 'y', 'M', 'i', 's', 's'
    };
    unsigned short *interface_list = NULL;
    void *device = NULL;
    void *pdo = NULL;
    NTSTATUS status;
    ULONG generic_access = 0xe2000000UL;
    const ULONG generic_mapping[4] = {1, 2, 4, 7};
    struct {
        unsigned char revision;
        unsigned char sbz1;
        unsigned short control;
        unsigned int owner;
        unsigned int group;
        unsigned int sacl;
        unsigned int dacl;
        unsigned char acl_revision;
        unsigned char acl_sbz1;
        unsigned short acl_size;
        unsigned short ace_count;
        unsigned short acl_sbz2;
        unsigned char ace_type;
        unsigned char ace_flags;
        unsigned short ace_size;
        unsigned int ace_mask;
        unsigned char sid[12];
    unsigned char second_ace[20];
    unsigned char third_ace[20];
    } security_descriptor = {
        .revision = 1,
        .control = 0x8004,
        .dacl = 20,
        .acl_revision = 2,
        .acl_size = 28,
        .ace_count = 1,
        .ace_type = 0,
        .ace_size = 20,
        .ace_mask = 0x10,
        .sid = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
    };
    unsigned char subject_context[0x20] __attribute__((aligned(8)));
    ULONG granted_access = 0;
    NTSTATUS access_status = STATUS_INVALID_PARAMETER;

    if (registry_path) {
        const struct unicode_string *path = registry_path;

        if (path->length == sizeof(USHORT))
            return rundown_fixture(driver_object, path->buffer[0]);
    }
    USHORT service_offset = service_path ? service_path->length / sizeof(USHORT) : 0;
    while (service_offset && service_path->buffer[service_offset - 1] != '\\')
        --service_offset;
    USHORT service_length = service_path ? service_path->length - service_offset * sizeof(USHORT) : 0;
    if (!extension || !extension->service_key_name.buffer || !service_path ||
        extension->service_key_name.length != service_length ||
        extension->service_key_name.maximum_length !=
            service_length + sizeof(USHORT) ||
        extension->service_key_name.buffer[
            extension->service_key_name.length / sizeof(USHORT)] != 0)
        return (NTSTATUS)0xc001000fL;
    for (USHORT index = 0;
         index < service_length / sizeof(USHORT); ++index)
        if (extension->service_key_name.buffer[index] !=
            service_path->buffer[service_offset + index])
            return (NTSTATUS)0xc0010010L;
    if (!force_base_relocation)
        return STATUS_INVALID_PARAMETER;
    RtlMapGenericMask(&generic_access, generic_mapping);
    if (generic_access != 0x02000007UL)
        return (NTSTATUS)0xc001000eL;
    SeCaptureSubjectContext(subject_context);
    {
        void *used_privileges = subject_context;
        unsigned char identification_context[0x20] __attribute__((aligned(8)));

        if (!SeAccessCheck(NULL, NULL, 0, MAXIMUM_ALLOWED | 0x80000000UL,
                           0x10, &used_privileges, generic_mapping, 0,
                           &granted_access, &access_status) ||
            granted_access != 0x80000017UL || used_privileges ||
            access_status != STATUS_SUCCESS) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc001003cL;
        }
        memcpy(identification_context, subject_context, sizeof(subject_context));
        *(void **)identification_context =
            *(void **)(identification_context + 0x10);
        *(ULONG *)(identification_context + 8) = 1;
        if (SeAccessCheck(&security_descriptor, identification_context, 0,
                          0x10, 0, NULL, generic_mapping, 1, &granted_access,
                          &access_status) || granted_access ||
            access_status != (NTSTATUS)0xc00000a5L) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc001003dL;
        }
    }
    if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                       NULL, generic_mapping, 1, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010020L;
    }
    SeLockSubjectContext(subject_context);
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 1, 0x10, 0,
                       NULL, generic_mapping, 1, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeUnlockSubjectContext(subject_context);
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc001002bL;
    }
    SeUnlockSubjectContext(subject_context);
    {
        struct {
            UCHAR revision;
            UCHAR sbz1;
            USHORT control;
            ULONG padding;
            void *owner;
            void *group;
            void *sacl;
            void *dacl;
        } absolute_descriptor = {
            .revision = 1,
            .control = 4,
            .dacl = &security_descriptor.acl_revision,
        };

        granted_access = 0;
        if (!SeAccessCheck(&absolute_descriptor, subject_context, 0, 0x10, 0,
                           NULL, generic_mapping, 1, &granted_access,
                           &access_status) || granted_access != 0x10 ||
            access_status != STATUS_SUCCESS ||
            SeAccessCheck(&absolute_descriptor, subject_context, 0, 0x20, 0,
                          NULL, generic_mapping, 1, &granted_access,
                          &access_status) || granted_access ||
            access_status != (NTSTATUS)0xc0000022L) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010035L;
        }
    }
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0,
                       MAXIMUM_ALLOWED, 0, NULL, generic_mapping, 1,
                       &granted_access, &access_status) ||
        granted_access != 0x10 || access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010023L;
    }
    security_descriptor.acl_size = 68;
    security_descriptor.ace_count = 3;
    security_descriptor.second_ace[0] = 1;
    security_descriptor.second_ace[2] = 20;
    security_descriptor.second_ace[4] = 0x20;
    security_descriptor.second_ace[8] = 1;
    security_descriptor.second_ace[9] = 1;
    security_descriptor.second_ace[15] = 1;
    security_descriptor.third_ace[0] = 0;
    security_descriptor.third_ace[2] = 20;
    security_descriptor.third_ace[4] = 0x20;
    security_descriptor.third_ace[8] = 1;
    security_descriptor.third_ace[9] = 1;
    security_descriptor.third_ace[15] = 1;
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0,
                       MAXIMUM_ALLOWED, 0, NULL, generic_mapping, 1,
                       &granted_access, &access_status) ||
        granted_access != 0x10 || access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010028L;
    }
    {
        struct privilege_set required = {
            .privilege_count = 1,
            .control = 1,
            .privileges = {{.low_part = 7}},
        };

        if (!SePrivilegeCheck(&required, subject_context, 1) ||
            !(required.privileges[0].attributes & 0x80000000UL) ||
            !SeSinglePrivilegeCheck(7, 1)) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010029L;
        }
        required.privileges[0].low_part = 8;
        if (SePrivilegeCheck(&required, subject_context, 1) ||
            required.privileges[0].attributes ||
            SeSinglePrivilegeCheck(8, 1) ||
            !SeSinglePrivilegeCheck(8, 0) ||
            SeSinglePrivilegeCheck(10, 1) ||
            !SeSinglePrivilegeCheck(13, 1) ||
            SeSinglePrivilegeCheck(0x10000000dULL, 1)) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc001002aL;
        }
        required.privilege_count = 0;
        if (!SePrivilegeCheck(&required, subject_context, 1)) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010036L;
        }
        required.control = 0;
        if (SePrivilegeCheck(&required, subject_context, 1)) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010037L;
        }
    }
    {
        void *used_privileges = subject_context;
        ULONG original_mask = security_descriptor.ace_mask;

        security_descriptor.ace_mask = 0x01080010UL;
        if (SeAccessCheck(&security_descriptor, subject_context, 0,
                          0x01000000UL, 0, &used_privileges, generic_mapping,
                          1, &granted_access, &access_status) ||
            granted_access || used_privileges ||
            access_status != (NTSTATUS)0xc0000061L ||
            !SeAccessCheck(&security_descriptor, subject_context, 0,
                           0x00080000UL, 0, &used_privileges, generic_mapping,
                           1, &granted_access, &access_status) ||
            granted_access != 0x00080000UL || used_privileges ||
            access_status != STATUS_SUCCESS) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010056L;
        }
        security_descriptor.ace_mask = original_mask;
    }
    status = verify_used_privileges(&security_descriptor, subject_context,
                                     generic_mapping);
    if (status) {
        SeReleaseSubjectContext(subject_context);
        return status;
    }
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0x10,
                       NULL, generic_mapping, 1, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010024L;
    }
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                       NULL, generic_mapping, 0, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010025L;
    }
    security_descriptor.ace_type = 1;
    granted_access = 0;
    if (SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                      NULL, generic_mapping, 1, &granted_access,
                      &access_status) || granted_access ||
        access_status != (NTSTATUS)0xc0000022L) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010021L;
    }
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                       NULL, generic_mapping, 0, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010027L;
    }
    security_descriptor.ace_type = 0;
    security_descriptor.ace_size = 19;
    if (SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                      NULL, generic_mapping, 1, &granted_access,
                      &access_status) || access_status !=
            (NTSTATUS)0xc0000022L) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc0010022L;
    }
    security_descriptor.acl_size = 48;
    security_descriptor.ace_count = 2;
    security_descriptor.ace_type = 0;
    security_descriptor.ace_size = 20;
    security_descriptor.ace_mask = 0x10;
    security_descriptor.second_ace[0] = 1;
    security_descriptor.second_ace[2] = 20;
    security_descriptor.second_ace[4] = 0x10;
    security_descriptor.second_ace[8] = 1;
    security_descriptor.second_ace[9] = 1;
    security_descriptor.second_ace[15] = 1;
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                       NULL, generic_mapping, 1, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc001002cL;
    }
    granted_access = 0;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0,
                       MAXIMUM_ALLOWED, 0, NULL, generic_mapping, 1,
                       &granted_access, &access_status) ||
        granted_access != 0x10 || access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc001002dL;
    }
    security_descriptor.ace_type = 1;
    security_descriptor.second_ace[0] = 0;
    granted_access = 0;
    if (SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                      NULL, generic_mapping, 1, &granted_access,
                      &access_status) || granted_access ||
        access_status != (NTSTATUS)0xc0000022L) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc001002eL;
    }
    security_descriptor.ace_type = 0;
    security_descriptor.ace_count = 1;
    security_descriptor.acl_size = 28;
    security_descriptor.ace_flags = 8;
    if (SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0x20,
                      NULL, generic_mapping, 1, &granted_access,
                      &access_status) || granted_access ||
        access_status != (NTSTATUS)0xc0000022L ||
        SeAccessCheck(&security_descriptor, subject_context, 0,
                      MAXIMUM_ALLOWED, 0, NULL, generic_mapping, 1,
                      &granted_access, &access_status) || granted_access ||
        access_status != (NTSTATUS)0xc0000022L) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc001004eL;
    }
    security_descriptor.ace_type = 1;
    security_descriptor.ace_count = 2;
    security_descriptor.acl_size = 48;
    if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x10, 0,
                       NULL, generic_mapping, 1, &granted_access,
                       &access_status) || granted_access != 0x10 ||
        access_status != STATUS_SUCCESS) {
        SeReleaseSubjectContext(subject_context);
        return (NTSTATUS)0xc001004fL;
    }
    {
        static const unsigned char system_sid[12] = {
            1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0
        };
        static const unsigned char owner_rights_sid[12] = {
            1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0
        };

        security_descriptor.owner = (ULONG)(security_descriptor.third_ace -
            (unsigned char *)&security_descriptor);
        memcpy(security_descriptor.third_ace, system_sid, sizeof(system_sid));
        security_descriptor.ace_count = 0;
        security_descriptor.acl_size = 8;
        if (!SeAccessCheck(&security_descriptor, subject_context, 0, 0x60000, 0,
                           NULL, generic_mapping, 1, &granted_access,
                           &access_status) || granted_access != 0x60000 ||
            access_status != STATUS_SUCCESS) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010050L;
        }
        security_descriptor.ace_count = 1;
        security_descriptor.acl_size = 28;
        security_descriptor.ace_flags = 0;
        security_descriptor.ace_type = 0;
        security_descriptor.ace_mask = 0x20000;
        memcpy(security_descriptor.sid, owner_rights_sid,
               sizeof(owner_rights_sid));
        if (!SeAccessCheck(&security_descriptor, subject_context, 0,
                           MAXIMUM_ALLOWED, 0, NULL, generic_mapping, 1,
                           &granted_access, &access_status) ||
            granted_access != 0x20000 || access_status != STATUS_SUCCESS ||
            SeAccessCheck(&security_descriptor, subject_context, 0, 0x40000, 0,
                          NULL, generic_mapping, 1, &granted_access,
                          &access_status) || granted_access ||
            access_status != (NTSTATUS)0xc0000022L) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010051L;
        }
        security_descriptor.third_ace[8] = 19;
        if (SeAccessCheck(&security_descriptor, subject_context, 0, 0x20000, 0,
                          NULL, generic_mapping, 1, &granted_access,
                          &access_status) || granted_access ||
            access_status != (NTSTATUS)0xc0000022L) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010052L;
        }
    }
    {
        static const UCHAR member_sids[][12] = {
            {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0},
            {1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0},
        };
        static const UCHAR administrators[] = {
            1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0,
        };
        struct {
            UCHAR revision, reserved;
            USHORT size, count, padding;
            UCHAR type, flags;
            USHORT ace_size;
            ULONG mask;
            UCHAR sid[16];
        } acl = {2, 0, sizeof(acl), 1, 0, 0, 0, 24, 0x10, {}};
        struct {
            UCHAR revision, reserved;
            USHORT control;
            ULONG padding;
            const void *owner, *group, *sacl, *dacl;
        } sd = {1, 0, 4, 0, NULL, NULL, NULL, &acl};

        for (unsigned int index = 0;
             index < sizeof(member_sids) / sizeof(member_sids[0]); ++index) {
            memcpy(acl.sid, member_sids[index], sizeof(member_sids[index]));
            acl.ace_size = 20;
            if (!SeAccessCheck(&sd, subject_context, 0, 0x10, 0, NULL,
                               generic_mapping, 1, &granted_access,
                               &access_status) || granted_access != 0x10) {
                SeReleaseSubjectContext(subject_context);
                return (NTSTATUS)0xc0010057L;
            }
        }
        memcpy(acl.sid, administrators, sizeof(administrators));
        acl.ace_size = 24;
        acl.type = 1;
        if (SeAccessCheck(&sd, subject_context, 0, 0x10, 0, NULL,
                          generic_mapping, 1, &granted_access, &access_status) ||
            granted_access || access_status != (NTSTATUS)0xc0000022L) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010058L;
        }
        sd.owner = administrators;
        if (!SeAccessCheck(&sd, subject_context, 0, 0x60000, 0, NULL,
                           generic_mapping, 1, &granted_access, &access_status) ||
            granted_access != 0x60000) {
            SeReleaseSubjectContext(subject_context);
            return (NTSTATUS)0xc0010059L;
        }
    }
    SeReleaseSubjectContext(subject_context);
    status = IoGetDeviceInterfaces((const void *)interface_class, NULL, 0,
                                    &interface_list);
    if (status != STATUS_SUCCESS || !interface_list || interface_list[0])
        return (NTSTATUS)0xc001000aL;
    ExFreePool(interface_list);
    if (IoCreateDevice(driver_object, 0, NULL, 0x22, 0, 0, &device) !=
            STATUS_SUCCESS || !device)
        return (NTSTATUS)0xc001000bL;
    status = IoRegisterDeviceInterface(device, (const void *)interface_class,
                                        NULL, &symbolic_name);
    if (status != STATUS_INVALID_DEVICE_REQUEST || symbolic_name.buffer ||
        symbolic_name.length || symbolic_name.maximum_length) {
        IoDeleteDevice(device);
        return (NTSTATUS)0xc001000cL;
    }
    {
        void *reported = device;

        if (IoReportDetectedDevice(driver_object, 0, 0, 1, NULL, NULL, 0,
                                   &reported) != STATUS_INVALID_PARAMETER_8 ||
            reported != device) {
            IoDeleteDevice(device);
            return (NTSTATUS)0xc0010049L;
        }
    }
    missing_name.length = sizeof(missing_path);
    missing_name.maximum_length = sizeof(missing_path);
    missing_name.buffer = missing_path;
    if (IoSetDeviceInterfaceState(&missing_name, 1) !=
            STATUS_OBJECT_NAME_INVALID ||
        IoSetDeviceInterfaceState(&missing_name, 0) != STATUS_SUCCESS) {
        IoDeleteDevice(device);
        return (NTSTATUS)0xc001000dL;
    }
    IoDeleteDevice(device);
    status = IoReportDetectedDevice(driver_object, 0, 0, 1, NULL, NULL, 0,
                                    &pdo);
    if (status != STATUS_SUCCESS || !pdo)
        return (NTSTATUS)0xc0010011L;
    {
        static USHORT log_conf[] =
            L"\\Registry\\Machine\\System\\ControlSet002\\Enum\\ROOT\\Pnp\\00000001\\LogConf";
        static USHORT boot_config[] = L"BootConfig";
        static USHORT basic_config[] = L"BasicConfigVector";
        unsigned char resources[44] = {
            [0] = 1, [12] = 1, [14] = 1, [16] = 1,
            [20] = 5, [24] = 4, [40] = 0xde, [41] = 0xad,
            [42] = 0xbe, [43] = 0xef,
        };
        unsigned char requirements[40] = {
            [0] = sizeof(requirements), [28] = 1, [32] = 1, [34] = 1,
        };
        ULONG invalid_requirements = 31;
        struct {
            ULONG length;
            ULONG type;
            unsigned char data[44];
        } boot = {.length = sizeof(boot)}, basic = {.length = sizeof(basic)};
        struct query_table queries[3] = {
            {.flags = 0x24, .name = boot_config, .entry_context = &boot},
            {.flags = 0x24, .name = basic_config, .entry_context = &basic},
        };
        void *reported = pdo;

        if (IoReportDetectedDevice(driver_object, 0, 0, 1, resources,
                                   requirements, 1, &reported) ||
            reported != pdo)
            return (NTSTATUS)0xc001004aL;
        resources[43] = 0;
        if (IoReportDetectedDevice(driver_object, 0, 0, 1, resources,
                                   &invalid_requirements, 1, &reported) !=
                STATUS_INVALID_PARAMETER || reported != pdo)
            return (NTSTATUS)0xc001004bL;
        requirements[36] = 1;
        if (IoReportDetectedDevice(driver_object, 0, 0, 1, resources,
                                   requirements, 1, &reported) !=
                STATUS_INVALID_PARAMETER || reported != pdo)
            return (NTSTATUS)0xc001004dL;
        requirements[36] = 0;
        resources[43] = 0xef;
        if (RtlQueryRegistryValuesEx(0, log_conf, queries, NULL) ||
            boot.length != sizeof(resources) || boot.type != 8 ||
            memcmp(boot.data, resources, sizeof(resources)) ||
            basic.length != sizeof(requirements) || basic.type != 10 ||
            memcmp(basic.data, requirements, sizeof(requirements)))
            return (NTSTATUS)0xc001004cL;
    }
    status = IoRegisterDeviceInterface(pdo, (const void *)interface_class,
                                       NULL, &symbolic_name);
    if (status != STATUS_SUCCESS || !symbolic_name.buffer)
        return (NTSTATUS)0xc0010012L;

    /* Target-device notifications resolve the FILE_OBJECT through an actual
     * TargetDeviceRelation IRP over this named FDO-to-PDO stack. */
    {
        static const USHORT target_name_buffer[] =
            L"\\Device\\WhiskyTargetRelation";
        static const ULONG target_event[4] = {
            0x85b03b7d, 0x7729c501, 0x619a4f22, 0x0e3176a4
        };
        struct unicode_string target_name = {
            sizeof(target_name_buffer) - sizeof(USHORT),
            sizeof(target_name_buffer), target_name_buffer
        };
        struct target_custom_notification target_notification = {0};
        void *target_device = NULL;

        target_pdo = pdo;
        *(void **)((UCHAR *)driver_object + 0x70) = target_dispatch;
        *(void **)((UCHAR *)driver_object + 0x70 + 2 * sizeof(void *)) =
            target_dispatch;
        *(void **)((UCHAR *)driver_object + 0x70 + 0x1b * sizeof(void *)) =
            target_dispatch;
        if (IoCreateDevice(driver_object, 0, &target_name, 0x22, 0, 0,
                           &target_fdo) != STATUS_SUCCESS || !target_fdo ||
            !IoAttachDeviceToDeviceStack(target_fdo, pdo))
            return (NTSTATUS)0xc0010060L;
        /* This driver has finished initializing this FDO before opening it. */
        *(ULONG *)((UCHAR *)target_fdo + 0x30) &= ~0x80UL;
        status = IoGetDeviceObjectPointer(&target_name, 0x80,
                                          &target_file_object, &target_device);
        if (status || !target_file_object || !target_device)
            return (NTSTATUS)(0xc0016000L | (status & 0xfff));
        status = IoRegisterPlugPlayNotification(
            3, 0, target_file_object, driver_object, target_callback, target_file_object,
            &target_notification_entry);
        if (status || !target_notification_entry)
            return (NTSTATUS)(0xc0016000UL | ((ULONG)status & 0xfff));
        target_notification.version = 1;
        target_notification.size = sizeof(target_notification);
        memcpy(target_notification.event, target_event, sizeof(target_event));
        target_notification.name_buffer_offset = -1;
        target_notification.payload = 0x76ab98efUL;
        target_change_count = 0;
        target_callback_errors = 0;
        status = IoReportTargetDeviceChange(
            pdo, &target_notification);
        if (status || target_change_count != 1 || target_callback_errors ||
            target_notification.file_object)
            return (NTSTATUS)0xc0010063L;
        status = check_asynchronous_target_change(pdo, &target_notification, 0);
        if (!status)
            status = check_asynchronous_target_change(pdo, &target_notification, 1);
        if (status)
            return status;
        status = IoUnregisterPlugPlayNotification(target_notification_entry);
        if (status)
            return (NTSTATUS)0xc0010064L;
        target_notification_entry = NULL;
        status = IoReportTargetDeviceChange(pdo, &target_notification);
        if (status || target_change_count != 3 || target_notification.file_object)
            return (NTSTATUS)0xc0010065L;
        ObDereferenceObject(target_file_object);
        target_file_object = NULL;
        status = check_deferred_file_close(&target_name);
        if (status)
            return status;
    }
    status = IoGetDeviceInterfaces(interface_class, pdo, 0, &interface_list);
    if (status || !interface_list || interface_list[0])
        return (NTSTATUS)0xc0010039L;
    ExFreePool(interface_list);
    status = IoGetDeviceInterfaces(interface_class, pdo, 1, &interface_list);
    if (status || !interface_list ||
        memcmp(interface_list, symbolic_name.buffer,
               symbolic_name.length + sizeof(USHORT)) ||
        interface_list[symbolic_name.length / sizeof(USHORT) + 1])
        return (NTSTATUS)0xc001003aL;
    ExFreePool(interface_list);
    {
        static const USHORT expected_symbolic_name[] =
            L"\\??\\ROOT#Pnp#00000001#{ebf1239c-ea33-4a76-912a-19fcce3517a4}";
        static USHORT registry_path[] =
            L"\\Registry\\Machine\\System\\ControlSet002\\Control\\DeviceClasses\\"
            L"{ebf1239c-ea33-4a76-912a-19fcce3517a4}\\"
            L"##?#ROOT#Pnp#00000001#{ebf1239c-ea33-4a76-912a-19fcce3517a4}\\#";
        static const USHORT value_name[] = {
            'S','y','m','b','o','l','i','c','L','i','n','k',0
        };
        struct unicode_string value = {0};
        struct query_table query[2] = {0};

        if (symbolic_name.length != sizeof(expected_symbolic_name) -
                                    sizeof(USHORT) ||
            memcmp(symbolic_name.buffer, expected_symbolic_name,
                   symbolic_name.length))
            return (NTSTATUS)0xc0010030L;

        query[0].flags = 0x24;
        query[0].name = (USHORT *)value_name;
        query[0].entry_context = &value;
        status = RtlQueryRegistryValuesEx(0, registry_path, query, NULL);
        if (status != STATUS_SUCCESS)
            return status;
        if (value.length != symbolic_name.length ||
            !value.buffer ||
            memcmp(value.buffer, symbolic_name.buffer, value.length)) {
            if (value.buffer)
                RtlFreeUnicodeString(&value);
            return (NTSTATUS)0xc001002fL;
        }
        RtlFreeUnicodeString(&value);
    }
    if (IoSetDeviceInterfaceState(&symbolic_name, 1) != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010013L;
    status = IoGetDeviceInterfaces(interface_class, pdo, 0, &interface_list);
    if (status || !interface_list ||
        memcmp(interface_list, symbolic_name.buffer,
               symbolic_name.length + sizeof(USHORT)) ||
        interface_list[symbolic_name.length / sizeof(USHORT) + 1])
        return (NTSTATUS)0xc001003bL;
    ExFreePool(interface_list);
    callback_count = arrival_count = removal_count = 0;
    KeInitializeEvent(interface_delivery, 1, 0);
    self_registration = NULL;
    unregister_from_callback = 0;
    self_unregister_status = STATUS_INVALID_PARAMETER;
    status = IoRegisterPlugPlayNotification(
        2, 1, (void *)interface_class, driver_object, callback,
        NULL, &self_registration);
    if (status != STATUS_SUCCESS || !self_registration ||
        wait_interface_delivery() ||
        arrival_count != 1)
        return (NTSTATUS)0xc0010014L;
    unregister_from_callback = 1;
    if (IoSetDeviceInterfaceState(&symbolic_name, 0) != STATUS_SUCCESS ||
        wait_interface_delivery() ||
        self_unregister_status != STATUS_SUCCESS ||
        unregister_test_callback(self_registration) !=
            STATUS_INVALID_PARAMETER)
        return (NTSTATUS)0xc0010015L;
    unregister_from_callback = 0;
    entry = NULL;
    status = IoRegisterPlugPlayNotification(
        2, 0, (void *)interface_class, driver_object, callback, NULL, &entry);
    if (status != STATUS_SUCCESS || !entry)
        return (NTSTATUS)0xc0010016L;
    {
        USHORT caller_buffer[128];
        struct unicode_string caller_name = symbolic_name;

        if (symbolic_name.length + sizeof(USHORT) > sizeof(caller_buffer))
            return STATUS_INVALID_PARAMETER;
        memcpy(caller_buffer, symbolic_name.buffer,
               symbolic_name.length + sizeof(USHORT));
        caller_buffer[1] = '\\';
        caller_name.buffer = caller_buffer;
        caller_name.maximum_length = sizeof(caller_buffer);
        verify_arrival_prefix = 1;
        arrival_prefix_matches = 0;
        if (IoSetDeviceInterfaceState(&symbolic_name, 0) != STATUS_SUCCESS ||
            removal_count != 1 ||
            IoSetDeviceInterfaceState(&caller_name, 1) != STATUS_SUCCESS)
            return (NTSTATUS)0xc0010017L;
        caller_buffer[1] = '?';
        if (wait_interface_delivery() || arrival_count != 2 ||
            !arrival_prefix_matches)
            return (NTSTATUS)0xc0010017L;
        verify_arrival_prefix = 0;
    }
    {
        USHORT case_buffer[128];
        struct unicode_string case_variant = symbolic_name;
        unsigned int characters = symbolic_name.length / sizeof(USHORT);

        if (characters + 1 > sizeof(case_buffer) / sizeof(case_buffer[0]))
            return STATUS_INVALID_PARAMETER;
        for (unsigned int index = 0; index < characters; ++index) {
            USHORT ch = symbolic_name.buffer[index];

            case_buffer[index] = (ch >= 'a' && ch <= 'z') ?
                                 ch - 'a' + 'A' : ch;
        }
        case_buffer[characters] = 0;
        case_variant.buffer = case_buffer;
        if (IoSetDeviceInterfaceState(&case_variant, 1) !=
                STATUS_OBJECT_NAME_EXISTS || arrival_count != 2)
            return (NTSTATUS)0xc001004dL;
    }
    removal_namespace_status = STATUS_INVALID_PARAMETER;
    verify_removal_namespace = 1;
    IoDeleteDevice(pdo);
    if (wait_interface_delivery())
        return (NTSTATUS)0xc0010018L;
    verify_removal_namespace = 0;
    if (removal_count != 2 || removal_namespace_status != STATUS_SUCCESS ||
        IoUnregisterPlugPlayNotification(entry) != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010018L;
    ExFreePool((void *)symbolic_name.buffer);
    symbolic_name.buffer = NULL;
    if (removal_count != 2)
        return (NTSTATUS)0xc0010019L;
    pdo = NULL;
    if (IoReportDetectedDevice(driver_object, 0, 0, 2, NULL, NULL, 0, &pdo) ||
        IoRegisterDeviceInterface(pdo, interface_class, NULL, &symbolic_name))
        return (NTSTATUS)0xc0010031L;
    {
        static const USHORT reference_buffer[] = L"Auxiliary";
        static const USHORT target_buffer[] = L"\\Device";
        struct unicode_string reference = {
            sizeof(reference_buffer) - sizeof(USHORT),
            sizeof(reference_buffer), reference_buffer
        };
        struct unicode_string target = {
            sizeof(target_buffer) - sizeof(USHORT),
            sizeof(target_buffer), target_buffer
        };
        struct unicode_string referenced_name = {0};
        NTSTATUS result = IoRegisterDeviceInterface(
            pdo, interface_class, &reference, &referenced_name);

        if (result)
            return result;
        if (referenced_name.length != symbolic_name.length +
                                      sizeof(USHORT) + reference.length ||
            memcmp(referenced_name.buffer, symbolic_name.buffer,
                   symbolic_name.length) ||
            referenced_name.buffer[symbolic_name.length / sizeof(USHORT)] != '\\' ||
            memcmp(referenced_name.buffer + symbolic_name.length / sizeof(USHORT) + 1,
                   reference.buffer, reference.length) ||
            IoSetDeviceInterfaceState(&referenced_name, 1) ||
            IoCreateSymbolicLink(&symbolic_name, &target) !=
                STATUS_OBJECT_NAME_COLLISION ||
            IoSetDeviceInterfaceState(&symbolic_name, 1) ||
            IoSetDeviceInterfaceState(&referenced_name, 0) ||
            IoCreateSymbolicLink(&symbolic_name, &target) !=
                STATUS_OBJECT_NAME_COLLISION ||
            IoSetDeviceInterfaceState(&symbolic_name, 0) ||
            IoCreateSymbolicLink(&symbolic_name, &target) ||
            IoDeleteSymbolicLink(&symbolic_name)) {
            RtlFreeUnicodeString(&referenced_name);
            return (NTSTATUS)0xc0010038L;
        }
        RtlFreeUnicodeString(&referenced_name);
    }
    later_registration = NULL;
    later_unregister_status = STATUS_INVALID_PARAMETER;
    callback_count = 0;
    if (IoRegisterPlugPlayNotification(2, 0, interface_class, driver_object,
                                       callback, &later_registration, &entry) ||
        IoRegisterPlugPlayNotification(2, 0, interface_class, driver_object,
                                       callback, NULL, &later_registration) ||
        IoSetDeviceInterfaceState(&symbolic_name, 1) ||
        wait_interface_delivery() ||
        later_unregister_status != STATUS_SUCCESS || callback_count != 1 ||
        IoUnregisterPlugPlayNotification(entry) != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010032L;
    IoDeleteDevice(pdo);
    ExFreePool((void *)symbolic_name.buffer);
    if (previous_registration &&
        (unload_status != STATUS_SUCCESS ||
         IoUnregisterPlugPlayNotification(previous_registration) !=
            STATUS_INVALID_PARAMETER))
        return (NTSTATUS)0xc0010004L;
    if (IoDeleteSymbolicLink(&link) != expected_delete_status)
        return (NTSTATUS)0xc0010008L;
    status = IoRegisterPlugPlayNotification(3, 0, (void *)(ULONG_PTR)1,
                                             driver_object, callback, NULL,
                                             &entry);
    if (status != STATUS_NO_SUCH_DEVICE || entry)
        return (NTSTATUS)0xc0010001L;
    status = IoRegisterPlugPlayNotification(3, 0, NULL, driver_object,
                                             callback, NULL, &entry);
    if (status != STATUS_INVALID_PARAMETER || entry)
        return (NTSTATUS)0xc0010002L;
    status = IoRegisterPlugPlayNotification(0, 0, NULL, driver_object,
                                             callback, NULL, &entry);
    if (status != STATUS_INVALID_PARAMETER_1 || entry)
        return (NTSTATUS)0xc0010003L;
    status = IoRegisterPlugPlayNotification(2, 0, NULL, driver_object,
                                             callback, NULL, &entry);
    if (status != STATUS_INVALID_PARAMETER || entry)
        return (NTSTATUS)0xc0010005L;
    status = IoRegisterPlugPlayNotification(
        2, 0, interface_class, driver_object,
        (notification_callback)(void *)interface_class, NULL, &entry);
    if (status != STATUS_INVALID_PARAMETER || entry)
        return (NTSTATUS)0xc001005dL;
    status = IoRegisterPlugPlayNotification(2, 0, interface_class,
                                             driver_object, callback, NULL,
                                             &entry);
    if (status != STATUS_SUCCESS || !entry ||
        IoUnregisterPlugPlayNotification(entry) != STATUS_SUCCESS)
        return (NTSTATUS)0xc0010006L;
    status = IoRegisterPlugPlayNotification(2, 0, interface_class,
                                             driver_object, callback, NULL,
                                             &previous_registration);
    if (status != STATUS_SUCCESS || !previous_registration)
        return (NTSTATUS)0xc0010007L;
    status = IoRegisterPlugPlayNotification(2, 0, interface_class,
                                             driver_object, callback, NULL,
                                             &unload_registration);
    if (status != STATUS_SUCCESS || !unload_registration)
        return (NTSTATUS)0xc0010009L;
    unload_status = STATUS_INVALID_PARAMETER;
    *(void (**)(void *))((unsigned char *)driver_object + 0x68) = DriverUnload;
    return STATUS_SUCCESS;
}
