typedef unsigned long ULONG;
typedef unsigned long long ULONGLONG;
typedef long NTSTATUS;

#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bb)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xc0000034)

typedef struct _DRIVER_OBJECT_PREFIX {
    unsigned char prefix[0x68];
    void (*unload)(void *);
} DRIVER_OBJECT_PREFIX;

extern NTSTATUS ZwQueryWnfStateData(const ULONGLONG *, const void *,
                                    const void *, ULONG *, void *, ULONG *);

static void wnf_test_unload(void *driver)
{
    (void)driver;
}

static void (*volatile wnf_test_unload_pointer)(void *) = wnf_test_unload;

#ifdef WHISKY_WNF_REGISTERED
typedef NTSTATUS (*WNF_CALLBACK)(void *, const ULONGLONG *, ULONG, ULONG,
                                 const void *, void *);
extern NTSTATUS ZwUpdateWnfStateData(const ULONGLONG *, const void *, ULONG,
                                     const void *, const void *, ULONG, ULONG);
extern NTSTATUS ExSubscribeWnfStateChange(void **, const ULONGLONG *, ULONG, ULONG,
                                          WNF_CALLBACK, void *);
extern void ExUnsubscribeWnfStateChange(void *);
extern NTSTATUS ExQueryWnfStateData(void *, ULONG *, void *, ULONG *);
extern void KeInitializeEvent(void *, ULONG, unsigned char);
extern long KeSetEvent(void *, long, unsigned char);
extern NTSTATUS KeWaitForSingleObject(void *, ULONG, unsigned char,
                                      unsigned char, const long long *);

/* 4-byte, untyped, system-scoped registration in the active SYSTEM hive. */
static const ULONGLONG registered_name = 0x00840b3aa3bc1075ULL;
static ULONGLONG event[3];
static volatile ULONG deliveries;
static volatile ULONG callback_error;

static NTSTATUS changed(void *subscription, const ULONGLONG *name, ULONG events,
                        ULONG stamp, const void *type, void *context)
{
    ULONG bytes = 4, value = 0, observed = 0;
    if (context != event || !name || *name != registered_name || events != 1 ||
        stamp != 1 || type || ExQueryWnfStateData(subscription, &observed, &value, &bytes) ||
        bytes != 4 || observed != stamp || value != 0x31415926)
        callback_error = 1;
    ++deliveries;
    KeSetEvent(event, 0, 0);
    return 0;
}

/* The active SYSTEM hive stores this registration as a relative security
 * descriptor, maximum length 8 and a 16-byte WNF type identifier. */
static const ULONGLONG typed_name = 0x0280032ea3bc0875ULL;
static const unsigned char type_id[16] = {
    0x63,0x64,0xf9,0x48,0xd6,0x52,0x85,0x4e,
    0x9c,0x02,0xf2,0xc1,0x4e,0x17,0x26,0x4e
};
static ULONGLONG entered[3], resume[3], latest[3];
static ULONGLONG empty[3], present[3], gone[3], drained[3];
static volatile ULONG calls, errors, transitions, completions;
static const long long deadline = -50000000;

static int failed_wait(void *signal)
{
    return KeWaitForSingleObject(signal, 0, 0, 0, &deadline) != 0;
}

static int valid_type(const unsigned char *type)
{
    if (!type)
        return 0;
    for (unsigned int i = 0; i < sizeof(type_id); ++i)
        if (type[i] != type_id[i])
            return 0;
    return 1;
}

static NTSTATUS watch(void *subscription, const ULONGLONG *name, ULONG events,
                      ULONG stamp, const void *type, void *context)
{
    if (!subscription || context != empty || !name || *name != typed_name ||
        !valid_type(type) || stamp || !events || (events & ~14U))
        __atomic_fetch_or(&errors, 1, __ATOMIC_RELAXED);
    if (events & 8) {
        if (++completions > 1)
            KeSetEvent(drained, 0, 0);
    }
    if (events & 2) {
        ++transitions;
        KeSetEvent(present, 0, 0);
    }
    if (events & 4) {
        ++transitions;
        KeSetEvent(transitions == 1 ? empty : gone, 0, 0);
    }
    return 0;
}

static NTSTATUS observe(void *subscription, const ULONGLONG *name, ULONG events,
                        ULONG stamp, const void *type, void *context)
{
    ULONG size = sizeof(ULONGLONG), seen = 0;
    ULONGLONG value = 0;
    ULONG turn = ++calls;

    if (context != entered || !name || *name != typed_name || events != 1 ||
        !valid_type(type) || stamp != (turn == 1 ? 1 : 3) ||
        ExQueryWnfStateData(subscription, &seen, &value, &size) ||
        size != sizeof(value) || seen != stamp || value != stamp)
        __atomic_fetch_or(&errors, 2, __ATOMIC_RELAXED);
    if (turn == 1) {
        KeSetEvent(entered, 0, 0);
        if (failed_wait(resume))
            __atomic_fetch_or(&errors, 4, __ATOMIC_RELAXED);
    } else {
        KeSetEvent(latest, 0, 0);
    }
    return 0;
}

static NTSTATUS typed_checks(void)
{
    static const unsigned char wrong[16] = {0};
    ULONGLONG value = 1, readback = 0;
    ULONG size = 8, stamp = 99;
    NTSTATUS failure = 0;
    void *reader = 0, *monitor = 0;
    const NTSTATUS invalid = (NTSTATUS)0xc000000d;

    KeInitializeEvent(entered, 0, 0);
    KeInitializeEvent(resume, 0, 0);
    KeInitializeEvent(latest, 0, 0);
    KeInitializeEvent(empty, 0, 0);
    KeInitializeEvent(present, 0, 0);
    KeInitializeEvent(gone, 0, 0);
    KeInitializeEvent(drained, 0, 0);
    if (ZwQueryWnfStateData(&typed_name, 0, 0, &stamp, &readback, &size) != invalid ||
        ZwQueryWnfStateData(&typed_name, wrong, 0, &stamp, &readback, &size) != invalid ||
        stamp != 99 || size != 8 || readback)
        return (NTSTATUS)0xc0020020;
    if (ZwQueryWnfStateData(&typed_name, type_id, 0, &stamp, &readback, &size) ||
        stamp || size || readback)
        return (NTSTATUS)0xc0020021;
    if (ExSubscribeWnfStateChange(&reader, &typed_name, 32, 0, observe, entered) != invalid ||
        reader)
        return (NTSTATUS)0xc0020022;
    if (ExSubscribeWnfStateChange(&monitor, &typed_name, 14, 0, watch, empty))
        return (NTSTATUS)0xc0020023;
    if (failed_wait(empty) || transitions != 1 || completions != 1) {
        failure = (NTSTATUS)0xc0020024;
        goto out;
    }
    if (ExSubscribeWnfStateChange((void **)1, &typed_name, 1, 0, observe, entered) !=
            (NTSTATUS)0xc0000005 ||
        ExSubscribeWnfStateChange(&reader, &typed_name, 1, 0, observe, entered) ||
        failed_wait(present) || transitions != 2) {
        failure = (NTSTATUS)0xc0020025;
        goto out;
    }
    if (ZwUpdateWnfStateData(&typed_name, &value, 8, type_id, 0, 0, 1) ||
        failed_wait(entered)) {
        failure = (NTSTATUS)0xc0020026;
        goto out;
    }
    for (value = 2; value <= 3; ++value) {
        if (ZwUpdateWnfStateData(&typed_name, &value, 8, type_id, 0, (ULONG)value - 1, 1)) {
            failure = (NTSTATUS)0xc0020027;
            goto out;
        }
    }
    if (ZwUpdateWnfStateData(&typed_name, &value, 8, wrong, 0, 3, 1) != invalid ||
        ZwUpdateWnfStateData(&typed_name, &value, 8, 0, 0, 3, 1) != invalid ||
        ZwUpdateWnfStateData(&typed_name, type_id, 9, type_id, 0, 3, 1) != invalid ||
        calls != 1 || completions != 1) {
        failure = (NTSTATUS)0xc0020028;
        goto out;
    }
    KeSetEvent(resume, 0, 0);
    if (failed_wait(latest) || failed_wait(drained) || calls != 2 || completions != 2) {
        failure = (NTSTATUS)0xc0020029;
        goto out;
    }
    ExUnsubscribeWnfStateChange(reader);
    reader = 0;
    if (failed_wait(gone) || transitions != 3 || errors) {
        failure = (NTSTATUS)0xc002002a;
        goto out;
    }
    size = 8;
    if (ZwQueryWnfStateData(&typed_name, type_id, 0, &stamp, &readback, &size) ||
        stamp != 3 || size != 8 || readback != 3)
        failure = (NTSTATUS)0xc002002b;
out:
    KeSetEvent(resume, 0, 0);
    if (reader)
        ExUnsubscribeWnfStateChange(reader);
    ExUnsubscribeWnfStateChange(monitor);
    if (!failure && (errors || transitions != 3 || calls != 2 || completions != 2))
        return (NTSTATUS)0xc002002c;
    return failure;
}

/* Repeatedly retire a subscription immediately after publishing. A
 * completed unsubscribe must exclude later callbacks, even on the next
 * publication. Every round uses a distinct context to detect stale work. */
struct retire_round {
    ULONG expected;
    volatile ULONG retired;
    volatile ULONG seen;
};
static struct retire_round rounds[16];
static volatile ULONG late_delivery;
static volatile ULONG self_calls;
static ULONGLONG self_done[3];

static NTSTATUS retire_observer(void *subscription, const ULONGLONG *name,
                                ULONG events, ULONG stamp, const void *type,
                                void *context)
{
    struct retire_round *round = context;

    if (!subscription || !name || *name != registered_name || type ||
        events != 1 || stamp != round->expected ||
        __atomic_load_n(&round->retired, __ATOMIC_ACQUIRE) ||
        __atomic_add_fetch(&round->seen, 1, __ATOMIC_RELAXED) != 1)
        __atomic_store_n(&late_delivery, 1, __ATOMIC_RELEASE);
    return 0;
}

static NTSTATUS retire_self(void *subscription, const ULONGLONG *name,
                            ULONG events, ULONG stamp, const void *type,
                            void *context)
{
    ULONG payload = 20;

    if (!name || *name != registered_name || events != 1 || stamp != 19 ||
        type || context != self_done || ++self_calls != 1 ||
        ZwUpdateWnfStateData(&registered_name, &payload, 4, 0, 0, 19, 1))
        __atomic_store_n(&late_delivery, 1, __ATOMIC_RELEASE);
    ExUnsubscribeWnfStateChange(subscription);
    KeSetEvent(self_done, 0, 0);
    return 0;
}

static NTSTATUS retirement_checks(void)
{
    ULONG value = 0, size = 4, stamp = 0;
    void *sub = 0;

    for (ULONG i = 0; i < 16; ++i) {
        struct retire_round *round = &rounds[i];
        NTSTATUS status;

        round->expected = i + 3;
        status = ExSubscribeWnfStateChange(&sub, &registered_name, 1,
                                            i + 2, retire_observer, round);
        if (status || !sub)
            return (NTSTATUS)0xc0020030;
        status = ZwUpdateWnfStateData(&registered_name, &round->expected, 4,
                                       0, 0, i + 2, 1);
        ExUnsubscribeWnfStateChange(sub);
        __atomic_store_n(&round->retired, 1, __ATOMIC_RELEASE);
        if (status || round->seen > 1)
            return (NTSTATUS)0xc0020031;
    }
    KeInitializeEvent(self_done, 0, 0);
    if (ExSubscribeWnfStateChange(&sub, &registered_name, 1, 18,
                                   retire_self, self_done))
        return (NTSTATUS)0xc0020032;
    value = 19;
    if (ZwUpdateWnfStateData(&registered_name, &value, 4, 0, 0, 18, 1) ||
        failed_wait(self_done)) {
        ExUnsubscribeWnfStateChange(sub);
        return (NTSTATUS)0xc0020033;
    }
    if (ZwQueryWnfStateData(&registered_name, 0, 0, &stamp, &value, &size) ||
        stamp != 20 || value != 20 || size != 4 || self_calls != 1 ||
        __atomic_load_n(&late_delivery, __ATOMIC_ACQUIRE))
        return (NTSTATUS)0xc0020034;
    /* Leave an idle callback registered for driver image rundown. */
    rounds[0].retired = 0;
    if (ExSubscribeWnfStateChange(&sub, &registered_name, 1, stamp,
                                   retire_observer, &rounds[0]))
        return (NTSTATUS)0xc0020035;
    return 0;
}

static NTSTATUS registered_checks(void)
{
    const long long limit = -30000000;
    ULONG stamp = 77, bytes = 4, value = 0xaaaaaaaa, payload = 0x31415926;
    ULONG extra_type[4] = { 1, 2, 3, 4 };
    void *sub = 0;
    NTSTATUS status;

    status = ZwQueryWnfStateData(&registered_name, 0, 0, &stamp, &value, &bytes);
    if (status || stamp || bytes || value != 0xaaaaaaaa)
        return (NTSTATUS)0xc0020010;
    KeInitializeEvent(event, 0, 0);
    status = ExSubscribeWnfStateChange(&sub, &registered_name, 1, 0, changed, event);
    if (status || !sub)
        return (NTSTATUS)0xc0020011;
    status = ZwUpdateWnfStateData(&registered_name, &payload, 4, 0, 0, 0, 1);
    if (!status)
        status = KeWaitForSingleObject(event, 0, 0, 0, &limit);
    ExUnsubscribeWnfStateChange(sub);
    if (status || callback_error || deliveries != 1)
        return (NTSTATUS)0xc0020012;
    bytes = 3;
    status = ZwQueryWnfStateData(&registered_name, 0, 0, &stamp, &value, &bytes);
    if (status != (NTSTATUS)0xc0000023 || stamp != 1 || bytes != 4 ||
        value != 0xaaaaaaaa)
        return (NTSTATUS)0xc0020013;
    if (ZwUpdateWnfStateData(&registered_name, &value, 4, 0, 0, 0, 1) !=
        (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020014;
    /* The target tests the full ULONG, including nonzero high bytes. */
    if (ZwUpdateWnfStateData(&registered_name, &value, 4, 0, 0, 0, 0x100) !=
        (NTSTATUS)0xc0000001)
        return (NTSTATUS)0xc0020019;
    if (ZwUpdateWnfStateData(&registered_name, extra_type, 5, 0, 0, 1, 1) !=
        (NTSTATUS)0xc000000d)
        return (NTSTATUS)0xc0020015;
    status = ZwQueryWnfStateData(&registered_name, extra_type, 0, &stamp, &value, &bytes);
    if (status || stamp != 1 || bytes != 4 || value != payload)
        return (NTSTATUS)0xc0020016;
    if (ZwUpdateWnfStateData(&registered_name, 0, 0, 0, 0, 1, 1))
        return (NTSTATUS)0xc0020017;
    status = ZwQueryWnfStateData(&registered_name, 0, 0, &stamp, 0, &bytes);
    if (status || stamp != 2 || bytes || deliveries != 1)
        return (NTSTATUS)0xc0020018;
    return 0;
}

#endif

NTSTATUS DriverEntry(DRIVER_OBJECT_PREFIX *driver, void *registry_path)
{
    ULONGLONG malformed = 0, missing_name = 0x12345678a3bc0875ULL;
    ULONG stamp = 0x13579bdf;
    ULONG size = 0;
    NTSTATUS status;

    (void)registry_path;
    driver->unload = wnf_test_unload_pointer;
    status = ZwQueryWnfStateData(&malformed, 0, 0, &stamp, 0, &size);
    if (status != (NTSTATUS)0xc000000d || stamp != 0x13579bdf || size)
        return (NTSTATUS)0xc0020003;
    status = ZwQueryWnfStateData(&missing_name, 0, (void *)1,
                                 &stamp, 0, &size);
    if (status != STATUS_NOT_SUPPORTED || stamp != 0x13579bdf || size)
        return (NTSTATUS)0xc0020001;
    status = ZwQueryWnfStateData(&missing_name, 0, 0, &stamp, 0, &size);
    if (status != STATUS_OBJECT_NAME_NOT_FOUND || size || stamp != 0x13579bdf)
        return (NTSTATUS)0xc0020002;
#ifdef WHISKY_WNF_REGISTERED
    status = registered_checks();
    if (!status)
        status = retirement_checks();
    return status ? status : typed_checks();
#else
    return 0;
#endif
}
