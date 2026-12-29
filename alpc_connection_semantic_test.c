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
_Static_assert(sizeof(struct message)==48, "PORT_MESSAGE plus payload");
_Static_assert(sizeof(struct oa)==48, "OBJECT_ATTRIBUTES");
_Static_assert(sizeof(struct context)==40, "ALPC context with header");
extern status_t ZwAlpcCreatePort(handle_t *, const struct oa *, const void *);
extern status_t ZwAlpcConnectPort(handle_t *, const struct name *, const struct oa *,
    const void *, uint32_t, const void *, void *, uintptr_t *, const void *, void *, const int64_t *);
extern status_t ZwAlpcConnectPortEx(handle_t *, const struct oa *, const struct oa *,
    const void *, uint32_t, const void *, void *, uintptr_t *, const void *, void *, const int64_t *);
extern status_t ZwAlpcAcceptConnectPort(handle_t *,handle_t,uint32_t,const struct oa *,
    const void *,void *,const void *,const void *,uint8_t);
extern status_t ZwAlpcDisconnectPort(handle_t,uint32_t);
extern status_t ZwAlpcSendWaitReceivePort(handle_t,uint32_t,const void *,const void *,
    void *,uintptr_t *,void *,const int64_t *);
extern status_t ZwClose(handle_t);
extern status_t PsCreateSystemThread(handle_t *,uint32_t,void *,handle_t,void *,void (*)(void *),void *);
extern void PsTerminateSystemThread(status_t);
extern status_t ZwWaitForSingleObject(handle_t,uint8_t,const int64_t *);
extern uintptr_t PsGetCurrentThreadId(void);
extern uintptr_t PsGetCurrentProcessId(void);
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

static const uint16_t path[] = u"\\WhiskyConnectionFixture";
static const struct name name = {sizeof(path)-2,sizeof(path),0,path};
static const struct oa named = {48,0,0,&name,0x200,0,0,0};
static const struct oa remote = {48,0,0,&name,0,0,0,0};
static const struct oa local = {48,0,0,0,0x200,0,0,0};
static const uint64_t settings[9] = {0,0,256,0,0,0,0,0,0};
static const int64_t bound = -30000000, poll = 0;
static handle_t listener;
static volatile uintptr_t client_tid,client_pid;
static volatile status_t child;
static uint32_t cookie;
static void unload(void *driver) { (void)driver; }
static void (*volatile anchor)(void *) = unload;

static void prepare(struct message *m,uint64_t value)
{
    m->total = sizeof(*m);
    m->data = 8;
    m->type = m->info = 0;
    m->pid = m->tid = m->callback = 0;
    m->id = m->pad = 0;
    m->payload = value;
}

static status_t connect(handle_t *out,unsigned scenario,struct message *m,
                        uintptr_t *size,const int64_t *timeout)
{
    if (scenario & 1)
        return ZwAlpcConnectPortEx(out,&remote,&local,settings,0x220000,0,m,size,0,0,timeout);
    return ZwAlpcConnectPort(out,&name,&local,settings,0x220000,0,m,size,0,0,timeout);
}

static status_t client(unsigned scenario)
{
    handle_t h = 0;
    struct message m,reply;
    uintptr_t size = sizeof(m);
    status_t s,error = 0;

    client_tid = PsGetCurrentThreadId();
    client_pid = PsGetCurrentProcessId();
    prepare(&m,0xfeed + scenario);
    s = connect(&h,scenario,&m,&size,&bound);
    if (scenario == 2)
        return s == 0xc0000041 && !h ? 0 : 0xc0050010;
    if (s || !h)
        return s ? s : 0xc0050011;
    if (size != sizeof(m) || m.payload != 0x12345678)
        error = 0xc0050012;
    prepare(&m,0x9876);
    if (!error && ZwAlpcSendWaitReceivePort(h,0x10000,&m,0,0,0,0,0))
        error = 0xc0050013;
    if (!error) {
        prepare(&m,0xaabbccdd);
        size = sizeof(reply);
        s = ZwAlpcSendWaitReceivePort(h,0x20000,&m,0,&reply,&size,0,&bound);
        if (scenario == 3) {
            if (s != 0xc0000037)
                error = 0xc0050014;
        } else if (s || reply.type != 2 || size != sizeof(reply) ||
                   reply.payload != 0xdecafbad || !reply.id)
            error = 0xc0050015;
    }
    if (!error && scenario < 2) {
        size = sizeof(reply);
        s = ZwAlpcSendWaitReceivePort(h,0,0,0,&reply,&size,0,&bound);
        if (s || reply.type != 3 || reply.payload != 0x5555)
            error = 0xc0050016;
    }
    if (ZwClose(h) && !error)
        error = 0xc0050017;
    return error;
}

static void worker(void *arg)
{
    child = client((unsigned)(uintptr_t)arg);
    PsTerminateSystemThread(0);
}

static status_t exchange(unsigned scenario)
{
    handle_t thread = 0,server = 0;
    struct message msg;
    struct context attr;
    uintptr_t size = 40;
    status_t error = 0,s;

    child = 0xc005000f;
    if (PsCreateSystemThread(&thread,0x100000,0,0,0,worker,(void *)(uintptr_t)scenario))
        return 0xc0050020;
    prepare(&msg,0x123);
    s = ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,0,&bound);
    if (s != 0xc0000023 || size != sizeof(msg) || msg.payload != 0x123) {
        error = 0xc0050021;
        goto done;
    }
    s = ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,0,&poll);
    if (s || msg.type != 10 || !msg.id || msg.tid != client_tid ||
        msg.pid != client_pid || msg.payload != 0xfeed + scenario) {
        error = 0xc0050022;
        goto done;
    }
    ++msg.tid;
    s = ZwAlpcAcceptConnectPort(&server,listener,0,&local,settings,&cookie,&msg,0,1);
    if (s != 0xc000021f || server) {
        error = 0xc0050023;
        goto done;
    }
    --msg.tid;
    msg.payload = 0x12345678;
    s = ZwAlpcAcceptConnectPort(&server,listener,0,&local,settings,&cookie,&msg,0,scenario != 2);
    if (s || (!!server != (scenario != 2))) {
        error = 0xc0050024;
        goto done;
    }
    if (scenario == 2)
        goto done;
    attr.allocated = 0x20000000;
    attr.valid = 0;
    size = sizeof(msg);
    s = ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,&attr,&bound);
    if (s || msg.type != 3 || msg.payload != 0x9876 || msg.tid != client_tid ||
        attr.valid != attr.allocated || attr.id != msg.id || attr.port != &cookie) {
        error = 0xc0050025;
        goto done;
    }
    size = sizeof(msg);
    s = ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,&attr,&bound);
    if (s || msg.type != 1 || msg.payload != 0xaabbccdd ||
        attr.id != msg.id || msg.tid != client_tid) {
        error = 0xc0050026;
        goto done;
    }
    if (scenario == 3) {
        if (ZwAlpcDisconnectPort(server,0) ||
            ZwAlpcDisconnectPort(server,0) != 0xc0000037)
            error = 0xc0050027;
        goto done;
    }
    msg.payload = 0xdecafbad;
    if (ZwAlpcSendWaitReceivePort(server,0x10000,&msg,0,0,0,0,0) ||
        ZwAlpcSendWaitReceivePort(server,0x10000,&msg,0,0,0,0,0) != 0xc0000702) {
        error = 0xc0050028;
        goto done;
    }
    prepare(&msg,0x5555);
    if (ZwAlpcSendWaitReceivePort(server,0x10000,&msg,0,0,0,0,0))
        error = 0xc0050029;
done:
    if (error)
        ZwAlpcDisconnectPort(listener,0);
    if (ZwWaitForSingleObject(thread,0,0) && !error)
        error = 0xc005002a;
    if (ZwClose(thread) && !error)
        error = 0xc005002b;
    if (server && ZwClose(server) && !error)
        error = 0xc005002c;
    return error ? error : child;
}

struct qos {
    uint32_t length, level;
    uint8_t tracking, effective, reserved[2];
};
struct security {
    uint32_t flags, padding;
    const struct qos *qos;
    handle_t handle;
};
struct attributes {
    uint32_t allocated, valid;
    struct security security;
    void *port, *message;
    uint32_t sequence, id, callback, pad;
};
extern status_t ZwAlpcQueryInformationMessage(handle_t,const struct message *,
    uint32_t,void *,uint32_t,uint32_t *);
extern status_t ZwAlpcCancelMessage(handle_t,uint32_t,const void *);
extern status_t ZwAlpcCreateSecurityContext(handle_t,uint32_t,struct security *);
extern status_t ZwAlpcDeleteSecurityContext(handle_t,uint32_t,handle_t);
extern void *KeGetCurrentThread(void);
extern uint8_t KeAlertThread(void *,uint8_t);
extern status_t KeDelayExecutionThread(uint8_t,uint8_t,const int64_t *);

static status_t exercise_messages(handle_t client, handle_t server, handle_t other)
{
    static const struct qos identify = {12,1,0,1,{0,0}};
    struct attributes a = {0xa0000000,0xa0000000,{0x20000,0,&identify,0},0,&cookie};
    struct attributes b = {0xa0000000};
    struct context send = {0x20000000,0x20000000,0,&cookie};
    struct context result = {0x20000000};
    struct message m, r;
    uintptr_t size = sizeof(m);
    uint32_t required = 0, handles[5] = {0};
    uint64_t modified = 0;
    uint32_t sid[4] = {0,0,0,0xfeedface};

    prepare(&m,1);
    if (ZwAlpcQueryInformationMessage(client,&m,2,0,0,0) != 0xc000000d ||
        ZwAlpcCancelMessage(client,16,&send.port) != 0xc000000d ||
        ZwAlpcCancelMessage(client,0,&send.port) != 0xc0000109)
        return 0xc0050040;
    if (ZwAlpcCreateSecurityContext(client,1,&a.security) != 0xc000000d ||
        ZwAlpcCreateSecurityContext(client,0,&a.security) || !a.security.handle)
        return 0xc0050041;
    a.security.flags = 0;
    if (ZwAlpcDeleteSecurityContext(other,0,a.security.handle) != 0xc0000008 ||
        ZwAlpcDeleteSecurityContext(client,1,a.security.handle) != 0xc000000d ||
        ZwAlpcSendWaitReceivePort(client,0,&m,&a,0,0,0,0) ||
        a.port != (void *)client || !a.id || !a.callback || a.sequence ||
        a.message != &cookie || ZwAlpcDeleteSecurityContext(client,0,a.security.handle) ||
        ZwAlpcDeleteSecurityContext(client,0,a.security.handle) != 0xc0000008 ||
        ZwAlpcSendWaitReceivePort(client,0,&m,&a,0,0,0,0) != 0xc0000008)
        return 0xc0050042;
    if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&r,&size,&b,&poll) ||
        (r.type & 255) != 1 || r.id != a.id || r.callback != a.callback ||
        b.valid != a.allocated || b.message || b.port != &cookie ||
        b.security.handle != a.security.handle || !b.sequence)
        return 0xc0050043;
    if (ZwAlpcQueryInformationMessage(server,&r,2,0,0,0) != 0x103 ||
        ZwAlpcQueryInformationMessage(other,&r,2,0,0,0) != 0xc0000022 ||
        ZwAlpcQueryInformationMessage(server,&r,2,0,0,&required) != 0xc000000d ||
        ZwAlpcQueryInformationMessage(server,&r,2,sid,0,0) != 0xc000000d ||
        ZwAlpcQueryInformationMessage(server,&r,2,0,1,0) != 0xc000000d ||
        ZwAlpcQueryInformationMessage(server,&r,4,0,0,0) != 0xc000000d ||
        ZwAlpcQueryInformationMessage(server,&r,3,handles,19,0) != 0xc0000004 ||
        ZwAlpcQueryInformationMessage(server,&r,3,handles,20,0) != 0xc0000008)
        return 0xc0050044;
    if (ZwAlpcQueryInformationMessage(server,&r,0,sid,11,&required) != 0xc0000023 ||
        required != 12 || sid[0] ||
        ZwAlpcQueryInformationMessage(server,&r,0,sid,sizeof(sid),&required) ||
        required != 12 || sid[0] != 0x101 || sid[1] != 0x05000000 ||
        sid[2] != 18 || sid[3] != 0xfeedface ||
        ZwAlpcQueryInformationMessage(server,&r,1,&modified,7,&required) != 0xc0000023 ||
        required != 8 || modified ||
        ZwAlpcQueryInformationMessage(server,&r,1,&modified,8,&required) ||
        !modified || modified == 18)
        return 0xc0050045;
    ++r.callback;
    if (ZwAlpcQueryInformationMessage(server,&r,2,0,0,0) != 0xc0000702)
        return 0xc0050046;
    r.callback = 0;
    if (ZwAlpcQueryInformationMessage(server,&r,2,0,0,0) != 0x103 ||
        ZwAlpcSendWaitReceivePort(server,0x30000,&r,0,&m,&size,0,&poll) != 0xc00000bb)
        return 0xc0050047;
    r.payload = 0x8765;
    if (ZwAlpcSendWaitReceivePort(server,0x10000,&r,0,0,0,0,0) ||
        ZwAlpcSendWaitReceivePort(client,0,0,0,&m,&size,&result,&poll) ||
        m.payload != 0x8765 || m.type != 2 || m.id != a.id || m.callback != a.callback ||
        result.message != &cookie || result.id != m.id || result.port != (void *)client ||
        ZwAlpcQueryInformationMessage(client,&m,2,0,0,0) != 0xc0000702)
        return 0xc0050048;
    prepare(&m,2);
    if (ZwAlpcSendWaitReceivePort(client,0,&m,&send,0,0,0,0))
        return 0xc0050049;
    ++send.callback;
    if (ZwAlpcCancelMessage(client,0,&send.port) != 0xc0000702)
        return 0xc005004a;
    --send.callback;
    send.message = 0;
    if (ZwAlpcCancelMessage(other,0,&send.port) != 0xc0000022 ||
        ZwAlpcCancelMessage(client,8,&send.port) != 0xc0000719)
        return 0xc005004b;
    send.message = &cookie;
    if (ZwAlpcCancelMessage(client,8,&send.port) ||
        ZwAlpcCancelMessage(client,0,&send.port) != 0xc0000702 ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&r,&size,0,&poll) != 0x102)
        return 0xc005004c;
    if (ZwAlpcSendWaitReceivePort(client,0,&m,&send,0,0,0,0) ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&r,&size,&result,&poll) ||
        ZwAlpcCancelMessage(server,0,&result.port) != 0x103 ||
        ZwAlpcCancelMessage(client,0,&send.port) != 0xc0000703 ||
        ZwAlpcQueryInformationMessage(client,&r,2,0,0,0) != 0xc0000703 ||
        ZwAlpcSendWaitReceivePort(client,0,0,0,&r,&size,0,&poll) ||
        r.type != 12 || size != 40 || r.data || r.id != send.id ||
        ZwAlpcCancelMessage(client,0,&send.port) != 0xc0000702)
        return 0xc005004d;
    return 0;
}

static status_t asynchronous(unsigned extended)
{
    handle_t h = 0, server = 0, other = 0;
    struct message m;
    uintptr_t size = sizeof(m);
    status_t s;

    prepare(&m,0x44);
    s = extended ? ZwAlpcConnectPortEx(&h,&remote,&local,settings,0x200000,
                        0,&m,&size,0,0,&poll) :
                   ZwAlpcConnectPort(&h,&name,&local,settings,0x200000,
                        0,&m,&size,0,0,&poll);
    if (s || !h || m.id || m.payload != 0x44)
        return 0xc0050030;
    if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&poll) ||
        (m.type & 255) != 10 || !m.id || !m.callback ||
        ZwAlpcAcceptConnectPort(&server,listener,0,&local,settings,&cookie,&m,0,1) ||
        !server || ZwAlpcCreatePort(&other,&local,settings)) {
        s = 0xc0050031;
        goto done;
    }
    uint32_t id = m.id;
    if (ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll) ||
        m.id != id || m.type != 2 || m.payload != 0x44)
        s = 0xc0050032;
    else
        s = exercise_messages(h,server,other);
done:
    if (other && ZwClose(other) && !s)
        s = 0xc0050033;
    if (server && ZwClose(server) && !s)
        s = 0xc0050034;
    if (ZwClose(h) && !s)
        s = 0xc0050035;
    return s;
}

static void *waiting_thread;
static void alert_worker(void *arg)
{
    const int64_t pause = -250000;
    (void)arg;
    KeDelayExecutionThread(0,0,&pause);
    KeAlertThread(waiting_thread,0);
    PsTerminateSystemThread(0);
}

static status_t alert_wait(void)
{
    handle_t thread = 0;
    uintptr_t size = sizeof(struct message);
    struct message m;
    status_t status;

    waiting_thread = KeGetCurrentThread();
    if (PsCreateSystemThread(&thread,0x100000,0,0,0,alert_worker,0))
        return 0xc0050050;
    status = ZwAlpcSendWaitReceivePort(listener,0x200000,0,0,&m,&size,0,&bound);
    if (ZwWaitForSingleObject(thread,0,0) || ZwClose(thread) || status != 0x101 ||
        ZwAlpcSendWaitReceivePort(listener,0x200000,0,0,&m,&size,0,&poll) != 0x102)
        return 0xc0050051;
    return 0;
}

status_t DriverEntry(void *driver,void *registry)
{
    status_t s;
    handle_t h = 0;
    struct message msg;
    uintptr_t size = sizeof(msg);
    (void)registry;
    *(void **)((unsigned char *)driver + 0x68) = (void *)anchor;
    prepare(&msg,0);
    if (connect(&h,0,&msg,&size,&poll) != 0xc0000034 || h)
        return 0xc0050001;
    if (ZwAlpcCreatePort(&listener,&named,settings) || !listener)
        return 0xc0050002;
    s = connect(&h,1,&msg,&size,&poll);
    if (s != 0x102 || h || ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,0,&poll) != 0x102)
        s = 0xc0050003;
    else
        s = 0;
    for (unsigned i=0; !s && i<4; ++i)
        s = exchange(i);
    for (unsigned i=0; !s && i<2; ++i)
        s = asynchronous(i);
    if (!s)
        s = alert_wait();
    if (ZwClose(listener) && !s)
        s = 0xc0050004;
    return s;
}
