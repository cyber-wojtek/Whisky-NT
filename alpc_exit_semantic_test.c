// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef uint32_t status_t;
typedef uintptr_t handle_t;
struct name { uint16_t length, capacity; uint32_t pad; const uint16_t *text; };
struct oa {
    uint32_t length, pad;
    handle_t root;
    const struct name *name;
    uint32_t flags, reserved;
    void *sd, *qos;
};
struct message {
    uint16_t data, total, type, info;
    uintptr_t pid, tid;
    uint32_t id, pad;
    uintptr_t callback;
    uint64_t payload;
};
struct context {
    uint32_t allocated, valid;
    void *port, *message;
    uint32_t sequence, id, callback, pad;
};
_Static_assert(sizeof(struct message) == 48, "message width");
extern status_t ZwAlpcCreatePort(handle_t *, const struct oa *, const void *);
extern status_t ZwAlpcConnectPort(handle_t *, const struct name *, const struct oa *,
    const void *, uint32_t, const void *, void *, uintptr_t *, const void *, void *, const int64_t *);
extern status_t ZwAlpcAcceptConnectPort(handle_t *, handle_t, uint32_t, const struct oa *,
    const void *, void *, const void *, const void *, uint8_t);
extern status_t ZwAlpcSendWaitReceivePort(handle_t, uint32_t, const void *, const void *,
    void *, uintptr_t *, void *, const int64_t *);
extern status_t ZwAlpcOpenSenderProcess(handle_t *, handle_t, const struct message *,
                                       uint32_t, uint32_t, const struct oa *);
extern status_t ZwAlpcDisconnectPort(handle_t, uint32_t);
extern status_t ObReferenceObjectByHandle(handle_t, uint32_t, void *, uint8_t, void **, void *);
extern void ObfDereferenceObject(void *);
extern status_t ZwClose(handle_t);
extern void *PsGetCurrentProcess(void);
extern uintptr_t PsGetCurrentProcessId(void);
extern uintptr_t PsGetProcessId(void *);
extern int64_t PsGetProcessCreateTimeQuadPart(const void *);
extern status_t PsLookupProcessByProcessId(uintptr_t, void **);
extern status_t PsSetCreateProcessNotifyRoutine(void (*)(uintptr_t, uintptr_t, uint8_t), uint8_t);
extern status_t KeDelayExecutionThread(uint8_t, uint8_t, const int64_t *);
extern status_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);

void *memcpy(void *dst, const void *src, uintptr_t count)
{
    unsigned char *out = dst;
    const unsigned char *in = src;

    while (count--)
        *out++ = *in++;
    return dst;
}

void *memset(void *dst, int value, uintptr_t count)
{
    unsigned char *out = dst;

    while (count--)
        *out++ = (unsigned char)value;
    return dst;
}

static const uint16_t path[] = u"\\WhiskyExitFixture";
static const struct name name = {sizeof(path)-2, sizeof(path), 0, path};
static const struct oa named = {48, 0, 0, &name, 0x200, 0, 0, 0};
static const struct oa kernel = {48, 0, 0, 0, 0x200, 0, 0, 0};
static const struct oa local = {48, 0, 0, 0, 0, 0, 0, 0};
static const uint64_t settings[9] = {0, 0, 256};
static const uint64_t duplex[9] = {0x20000, 0, 256};
static const int64_t bound = -100000000, poll = 0, tick = -100000;
static handle_t listener;
static volatile uintptr_t pid, exited;
static void *volatile identity;
static volatile uint32_t round_no, child_error;
static uint32_t cookie[2];
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static void notify(uintptr_t parent, uintptr_t id, uint8_t create)
{
    struct message msg = { .data = 8, .total = 48 };
    uintptr_t size = sizeof(msg);
    handle_t client = 0;
    status_t s;
    (void)parent;

    if (!create) {
        if (pid == id) {
            DbgPrintEx(0, 0, "W087 exit notification round=%u id=%llu\n",
                       round_no, (unsigned long long)id);
            exited = id;
        }
        return;
    }
    if (pid || !round_no || id != PsGetCurrentProcessId())
        return;
    pid = id;
    identity = PsGetCurrentProcess();
    msg.payload = 0x400 + round_no;
    s = ZwAlpcConnectPort(&client, &name, &local, duplex, 0x220000, 0,
                          &msg, &size, 0, 0, &bound);
    if (!s && client && msg.payload == 0x500 + round_no) {
        msg = (struct message){ .data = 8, .total = 48, .payload = 0x600 + round_no };
        s = ZwAlpcSendWaitReceivePort(client, 0, &msg, 0, 0, 0, 0, 0);
    } else if (!s) {
        s = 0xc0870001;
    }
    child_error = s;
    DbgPrintEx(0, 0, "W087 sent round=%u status=%08x\n", round_no, s);
    /* The process-local handle is intentionally left for group exit. */
}

static status_t exchange(unsigned n, uintptr_t previous)
{
    handle_t server = 0, sender = 0, stale = 0x1234;
    struct message m = {}, close = {};
    struct context attr = { .allocated = 0x20000000 };
    uintptr_t size = sizeof(m);
    void *held = 0, *found = 0;
    int64_t created;
    status_t s, result = 0;

    exited = pid = 0;
    identity = 0;
    child_error = 0;
    round_no = n;
    DbgPrintEx(0, 0, "W087 ready round=%u\n", n);
    s = ZwAlpcSendWaitReceivePort(listener, 0, 0, 0, &m, &size, 0, &bound);
    if (s || !pid || pid == previous || pid == PsGetCurrentProcessId() ||
        m.pid != pid || m.payload != 0x400 + n || m.type != 10)
        return 0xc0870010;
    m.payload = 0x500 + n;
    s = ZwAlpcAcceptConnectPort(&server, listener, 0, &kernel, duplex,
                                &cookie[n-1], &m, 0, 1);
    if (s || !server)
        return 0xc0870011;
    size = sizeof(m);
    s = ZwAlpcSendWaitReceivePort(listener, 0, 0, 0, &m, &size, &attr, &bound);
    if (s || m.type != 1 || m.pid != pid || !m.tid || m.payload != 0x600 + n ||
        attr.port != &cookie[n-1] || attr.id != m.id || child_error) {
        result = 0xc0870012;
        goto done;
    }
    s = ZwAlpcOpenSenderProcess(&sender, server, &m, 0, 0x1000, &kernel);
    if (s || !sender || ObReferenceObjectByHandle(sender, 0x1000, 0, 0, &held, 0) ||
        !held || held != identity || PsGetProcessId(held) != pid) {
        result = 0xc0870013;
        goto done;
    }
    created = PsGetProcessCreateTimeQuadPart(held);
    if (!created || ZwClose(sender)) {
        result = 0xc0870014;
        goto done;
    }
    sender = 0;
    DbgPrintEx(0, 0, "W087 retained round=%u id=%llu message=%u\n",
               n, (unsigned long long)pid, m.id);
    size = sizeof(close);
    attr.valid = 0;
    s = ZwAlpcSendWaitReceivePort(listener, 0, 0, 0, &close, &size, &attr, &bound);
    DbgPrintEx(0, 0, "W087 close round=%u status=%08x type=%u exit=%llu\n",
               n, s, close.type, (unsigned long long)exited);
    if (s || size != 48 || close.type != 5 || close.pid || close.tid ||
        close.payload != (uint64_t)created || attr.port != &cookie[n-1]) {
        result = 0xc0870015;
        goto done;
    }
    if (ZwAlpcOpenSenderProcess(&stale, server, &m, 0, 0x1000, &kernel) !=
        0xc0000702 || stale != 0x1234 ||
        ZwAlpcSendWaitReceivePort(server, 0x10000, &m, 0, 0, 0, 0, 0) != 0xc0000702 ||
        PsGetProcessId(held) != pid || PsGetProcessCreateTimeQuadPart(held) != created) {
        result = 0xc0870016;
        goto done;
    }
    size = sizeof(close);
    if (ZwAlpcSendWaitReceivePort(listener, 0, 0, 0, &close, &size, 0, &poll) != 0x102) {
        result = 0xc0870017;
        goto done;
    }
    for (unsigned i = 0; i < 200 && exited != pid; i++)
        KeDelayExecutionThread(0, 0, &tick);
    if (exited != pid)
        result = 0xc0870018;
done:
    if (held)
        ObfDereferenceObject(held);
    if (sender)
        ZwClose(sender);
    if (server && ZwClose(server) && !result)
        result = 0xc0870019;
    if (result)
        return result;
    for (unsigned i = 0; i < 200; i++) {
        found = 0;
        s = PsLookupProcessByProcessId(pid, &found);
        if (s == 0xc000000b && !found) {
            DbgPrintEx(0, 0, "W087 rundown round=%u stale=2 notices=1 cid_retired=1\n", n);
            return 0;
        }
        if (!s && found)
            ObfDereferenceObject(found);
        KeDelayExecutionThread(0, 0, &tick);
    }
    return 0xc087001a;
}

status_t DriverEntry(void *driver, void *registry)
{
    status_t result;
    (void)registry;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = anchor;
    result = ZwAlpcCreatePort(&listener, &named, settings);
    if (result)
        return result;
    result = PsSetCreateProcessNotifyRoutine(notify, 0);
    if (!result) {
        result = exchange(1, 0);
        if (!result)
            result = exchange(2, pid);
        if (result)
            ZwAlpcDisconnectPort(listener, 0);
        if (PsSetCreateProcessNotifyRoutine(notify, 1) && !result)
            result = 0xc0870020;
    }
    if (ZwClose(listener) && !result)
        result = 0xc0870021;
    return result;
}
