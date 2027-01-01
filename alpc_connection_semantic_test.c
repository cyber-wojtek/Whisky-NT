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
extern status_t ZwAlpcOpenSenderProcess(handle_t *,handle_t,const struct message *,
                                       uint32_t,uint32_t,const struct oa *);
extern status_t ObReferenceObjectByHandle(handle_t,uint32_t,void *,uint8_t,void **,void *);
extern void ObfDereferenceObject(void *);
extern uintptr_t PsGetProcessId(void *);
extern void *PsGetProcessServerSilo(void *);
extern status_t ZwAlpcQueryInformation(handle_t,uint32_t,void *,uint32_t,uint32_t *);
extern status_t ZwAlpcSetInformation(handle_t,uint32_t,const void *,uint32_t);
extern void *PsGetCurrentProcess(void);
extern int64_t PsGetProcessCreateTimeQuadPart(const void *);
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
static const struct oa process_local = {48,0,0,0,0,0,0,0};
static const uint64_t settings[9] = {0,0,256};
static const uint64_t duplex[9] = {0x20000,0,256};
static const uint64_t system_port[9] = {0x100000,0,256};
static uint64_t system_created;
struct basic { uint32_t flags, sequence; void *port; };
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
        return ZwAlpcConnectPortEx(out,&remote,&local,duplex,0x220000,0,m,size,0,0,timeout);
    return ZwAlpcConnectPort(out,&name,&local,duplex,0x220000,0,m,size,0,0,timeout);
}

static status_t client(unsigned scenario)
{
    handle_t h = 0;
    struct message m,reply;
    uintptr_t size = sizeof(m);
    status_t s,error = 0;

    system_created = PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess());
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

static status_t check_sender(handle_t port, const struct message *message, int sync,
                             handle_t *keep)
{
    struct message m = *message;
    handle_t h = 0;
    void *process = 0;
    status_t status;

    ++m.callback;
    if (ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,&local) != 0xc0000702 || h)
        return 0xc00500a0;
    --m.callback;
    ++m.pid;
    if (ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,&local) !=
        (sync ? 0xc000000b : 0xc0000022) || h)
        return 0xc00500a1;
    --m.pid;
    if (sync) {
        ++m.tid;
        if (ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,&local) != 0xc000000b || h)
            return 0xc00500a2;
        --m.tid;
    } else {
        /* A process ID is never a valid thread ID, even for the owner.
         * The failed lookup must leave the caller's handle unchanged. */
        h = 0x1234;
        m.tid = m.pid;
        status = ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,&local);
        if (status != 0xc000000b || h != 0x1234) {
            if (!status)
                ZwClose(h);
            return 0xc00500ac;
        }
        h = 0;
        m.tid = 0;
        status = ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,&local);
        if (status || !h || ZwClose(h))
            return 0xc00500ad;
        m.tid = message->tid;
        h = 0;
    }
    if (ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,&named) != 0xc0000030 || h)
        return 0xc00500a3;
    if (ZwAlpcOpenSenderProcess((handle_t *)1,port,&m,0,0x1000,&local) != 0xc0000005)
        return 0xc00500a4;
    m.callback = 0;
    status = ZwAlpcOpenSenderProcess(&h,port,&m,0,0x1000,sync ? &local : &process_local);
    if (status || !h)
        return 0xc00500a5;
    status = ObReferenceObjectByHandle(h,0x1000,0,0,&process,0);
    if (status || !process || PsGetProcessId(process) != message->pid ||
        PsGetProcessServerSilo(process) || (sync && PsGetProcessCreateTimeQuadPart(process)
                                               != (int64_t)system_created))
        status = 0xc00500a6;
    if (process)
        ObfDereferenceObject(process);
    if (!status && keep)
        *keep = h;
    else if (ZwClose(h) && !status)
        status = 0xc00500a7;
    return status;
}

static status_t exchange(unsigned scenario)
{
    handle_t thread = 0,server = 0, sender_handle = 0;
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
    error = check_sender(listener,&msg,1,&sender_handle);
    if (error)
        goto done;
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
    handle_t stale = 0;
    if (ZwAlpcOpenSenderProcess(&stale,listener,&msg,0,0x1000,&local) != 0xc0000702 ||
        stale) {
        error = 0xc00500a8;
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
    error = check_sender(server,&msg,1,0);
    if (error)
        goto done;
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
    if (sender_handle) {
        void *process = 0;
        if (ObReferenceObjectByHandle(sender_handle,0x1000,0,0,&process,0) ||
            !process || PsGetProcessId(process) != client_pid)
            error = 0xc00500a9;
        if (process)
            ObfDereferenceObject(process);
        if (ZwClose(sender_handle) && !error)
            error = 0xc00500aa;
    }
    if (!error && !child && scenario < 2) {
        size = 40;
        attr.allocated = 0x20000000;
        attr.valid = 0;
        if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,&attr,&poll)
                != 0xc0000023 || size != 48 || attr.valid != attr.allocated ||
            attr.port != &cookie || !attr.id || !attr.callback || !attr.sequence)
            return 0xc0050080;
        struct context retry = attr;
        attr.valid = 0;
        if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,&attr,&poll) ||
            msg.type != 5 || msg.total != 48 || msg.data != 8 ||
            msg.pid || msg.tid || !system_created || msg.payload != system_created || msg.info ||
            retry.id != msg.id || retry.callback != msg.callback ||
            retry.sequence != attr.sequence || attr.id != msg.id ||
            attr.port != &cookie || attr.valid != attr.allocated)
            return 0xc0050081;
        if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&msg,&size,0,&poll) != 0x102)
            return 0xc0050082;
    }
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
extern void KeInitializeEvent(void *,uint8_t,uint8_t);
extern long KeSetEvent(void *,long,uint8_t);
extern status_t KeWaitForSingleObject(void *,long,uint8_t,uint8_t,const int64_t *);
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
    handle_t foreign = 0;
    if (ZwAlpcOpenSenderProcess(&foreign,other,&r,0,0x1000,&local) != 0xc0000022 ||
        foreign)
        return 0xc00500ab;
    status_t sender_status = check_sender(listener,&r,0,0);
    if (sender_status)
        return sender_status;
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

static status_t delivery_flags(handle_t h, handle_t server, unsigned mode)
{
    struct basic info = {0};
    uint32_t length = 0;
    struct message msg;
    uintptr_t size = sizeof(msg);
    const uint64_t bad[9] = {0x1000,0,256};
    const uint64_t enable[9] = {0x120000,0,40};

    if (ZwAlpcQueryInformation(h,0,&info,15,&length) != 0xc0000004 ||
        length != sizeof(info) ||
        ZwAlpcQueryInformation(h,0,&info,sizeof(info),&length) ||
        info.port != (void *)h || info.flags != (mode == 1 ? 0 : 0x20000))
        return 0xc0050086;
    length = 0x1234;
    if (ZwAlpcQueryInformation(h,1,&info,sizeof(info),&length) != 0xc000000d ||
        length != 0x1234 || ZwAlpcSetInformation(h,1,bad,72) != 0xc000000d ||
        ZwAlpcSetInformation(h,1,settings,71) != 0xc0000004)
        return 0xc0050087;
    if (ZwAlpcSetInformation(h,1,settings,72))
        return 0xc0050088;
    prepare(&msg,0x123);
    if (ZwAlpcSendWaitReceivePort(server,0x10000,&msg,0,0,0,0,0) != 0xc0000707 ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&msg,&size,0,&poll) != 0x102)
        return 0xc0050089;
    if (mode == 0)
        return 0;
    if (ZwAlpcSetInformation(h,1,enable,72) ||
        ZwAlpcQueryInformation(h,0,&info,sizeof(info),0) || info.flags != 0x20000 ||
        ZwAlpcSendWaitReceivePort(server,0x10000,&msg,0,0,0,0,0) ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&msg,&size,0,&poll) ||
        msg.payload != 0x123 || msg.type != 3)
        return 0xc005008a;
    if (mode == 2 && (ZwAlpcDisconnectPort(server,0) ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&msg,&size,0,&poll) != 0x102))
        return 0xc005008b;
    return 0;
}

static status_t asynchronous(unsigned extended, unsigned mode)
{
    handle_t h = 0, server = 0, other = 0;
    struct message m;
    uintptr_t size = sizeof(m);
    status_t s;

    prepare(&m,0x44);
    const uint64_t *client_settings = mode == 1 ? settings : duplex;
    uint64_t created = mode == 2 ? system_created :
        PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess());
    s = extended ? ZwAlpcConnectPortEx(&h,&remote,&local,client_settings,0x200000,
                        0,&m,&size,0,0,&poll) :
                   ZwAlpcConnectPort(&h,&name,&local,client_settings,0x200000,
                        0,&m,&size,0,0,&poll);
    if (s || !h || m.id || m.payload != 0x44)
        return 0xc0050030;
    if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&poll) ||
        (m.type & 255) != 10 || !m.id || !m.callback ||
        ZwAlpcAcceptConnectPort(&server,listener,0,mode == 2 ? &local : &process_local,
                                mode == 2 ? system_port : settings,&cookie,&m,0,1) ||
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
    if (!s)
        s = delivery_flags(h,server,mode);
done:
    if (other && ZwClose(other) && !s)
        s = 0xc0050033;
    if (server && ZwClose(server) && !s)
        s = 0xc0050034;
    size = sizeof(m);
    if (!s && mode) {
        struct context attr = {0x20000000};
        struct basic info;
        status_t first = ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,&attr,&poll);

        if (first)
            s = 0xc0050083;
        else if (size != sizeof(m) || m.type != 5 || m.pid || m.tid ||
                 m.total != sizeof(m) || m.data != 8 || m.info || !created ||
                 m.payload != created || !m.id || !m.callback ||
                 attr.valid != attr.allocated || attr.port != (void *)h ||
                 attr.id != m.id || attr.callback != m.callback ||
                 ZwAlpcQueryInformation(h,0,&info,sizeof(info),0) ||
                 info.sequence != attr.sequence)
            s = 0xc0050084;
    }
    if (!s && ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll) != 0x102)
        s = 0xc0050085;
    prepare(&m,0xabc);
    if (!s && ZwAlpcSendWaitReceivePort(h,0x10000,&m,0,0,0,0,0) != 0xc0000037)
        s = 0xc005008c;
    if (ZwClose(h) && !s)
        s = 0xc0050035;
    return s;
}

/* The pending request belongs to the listener until the server flushes it.
 * A repeated disconnect can still set bit zero before the close. */
static status_t pending_close(unsigned preserve)
{
    struct message m, r;
    uintptr_t size = sizeof(m);
    handle_t h = 0, server = 0;
    status_t result = 0;
    struct context attr = {0x20000000};
    struct basic info;

    prepare(&m,0x4567);
    if (ZwAlpcConnectPort(&h,&name,&process_local,duplex,0,0,&m,&size,0,0,&poll))
        return 0xc0050090;
    if (ZwAlpcSendWaitReceivePort(h,0x10000,&m,0,0,0,0,0) != 0xc0000707 ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&poll) || m.type != 10) {
        result = 0xc0050091;
        goto done;
    }
    if (preserve == 3) {
        if (ZwAlpcAcceptConnectPort(&server,listener,0,&process_local,settings,
                                    &cookie,&m,0,0) || server ||
            ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll) != 0xc0000041 ||
            ZwAlpcSendWaitReceivePort(h,0x10000,&m,0,0,0,0,0) != 0xc0000041)
            result = 0xc0050092;
        goto done;
    }
    if (ZwAlpcAcceptConnectPort(&server,listener,0,&process_local,duplex,
                                &cookie,&m,0,1) ||
        ZwAlpcQueryInformation(server,0,&info,sizeof(info),0) ||
        info.flags || info.port != &cookie ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll)) {
        result = 0xc0050093;
        goto done;
    }
    prepare(&m,0xabc);
    if (ZwAlpcSendWaitReceivePort(h,0,&m,0,0,0,0,0) ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&r,&size,&attr,&poll) ||
        r.type != 1 || r.payload != 0xabc || attr.port != &cookie ||
        ZwAlpcDisconnectPort(server,2) != 0xc000000d ||
        ZwAlpcDisconnectPort(server,preserve == 1) ||
        ZwAlpcDisconnectPort(server,preserve == 2) != 0xc0000037 ||
        ZwAlpcQueryInformationMessage(listener,&r,2,0,0,0) != 0x103 ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll) != 0x102) {
        result = 0xc0050094;
        goto done;
    }
    if (ZwClose(server)) {
        result = 0xc0050095;
        goto done;
    }
    server = 0;
    if (ZwAlpcQueryInformationMessage(listener,&r,2,0,0,0) !=
            (preserve ? 0x103 : 0xc0000702) ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll) || m.type != 5 ||
        ZwAlpcSendWaitReceivePort(h,0,0,0,&m,&size,0,&poll) != 0x102)
        result = 0xc0050096;
done:
    if (server && ZwClose(server) && !result)
        result = 0xc0050097;
    if (ZwClose(h) && !result)
        result = 0xc0050098;
    if (!result && preserve != 3 &&
        ZwAlpcQueryInformationMessage(listener,&r,2,0,0,0) != 0xc0000702)
        result = 0xc0050099;
    if (!result && ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&poll) != 0x102)
        result = 0xc005009a;
    return result;
}

enum sender_case { retain_thread, race_reply, race_lookup };

struct sender_state {
    uint64_t ready[3], release[3];
    enum sender_case scenario;
    handle_t client;
    uintptr_t pid, tid;
    void *process;
    status_t ready_status, status;
};

/* The worker owns the sending CID. The parent closes the kernel handles
 * only after joining, so termination and endpoint rundown are independent. */
static void sender_worker(void *arg)
{
    struct sender_state *state = arg;
    struct message m;
    struct context send = {0x20000000,0x20000000,0,&cookie};
    uintptr_t size = sizeof(m);
    status_t s;

    state->process = PsGetCurrentProcess();
    state->pid = PsGetCurrentProcessId();
    state->tid = PsGetCurrentThreadId();
    prepare(&m,0x6123);
    s = connect(&state->client,state->scenario,&m,&size,&bound);
    if (!s) {
        prepare(&m,0x6124);
        s = ZwAlpcSendWaitReceivePort(state->client,0,&m,&send,0,0,0,0);
    }
    state->ready_status = s;
    KeSetEvent(state->ready,0,0);
    if (!s) {
        s = KeWaitForSingleObject(state->release,0,0,0,&bound);
        if (!s && state->scenario != retain_thread)
            s = ZwAlpcDisconnectPort(state->client,0);
    }
    state->status = s;
    PsTerminateSystemThread(0);
}

static status_t reference_sender(handle_t server, const struct message *m,
                                 void **process)
{
    handle_t h = 0x1234;
    status_t s = ZwAlpcOpenSenderProcess(&h,server,m,0,0x1000,&local);

    if (s)
        return h == 0x1234 ? s : 0xc00500b0;
    if (!h || h == 0x1234)
        return 0xc00500b1;
    if (ObReferenceObjectByHandle(h,0x1000,0,0,process,0) || !*process)
        s = 0xc00500b2;
    if (ZwClose(h) && !s)
        s = 0xc00500b3;
    return s;
}

static status_t sender_lifetime(enum sender_case scenario)
{
    struct sender_state state = {0};
    struct message m;
    struct context attr = {0x20000000};
    uintptr_t size = sizeof(m);
    handle_t thread = 0, server = 0;
    void *held = 0, *opened = 0, *stale = 0;
    status_t error = 0, raced = 0;

    state.scenario = scenario;
    KeInitializeEvent(state.ready,0,0);
    KeInitializeEvent(state.release,0,0);
    if (PsCreateSystemThread(&thread,0x100000,0,0,0,sender_worker,&state))
        return 0xc00500b4;
    if (ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&bound) ||
        m.type != 10 || m.payload != 0x6123 || size != sizeof(m) ||
        ZwAlpcAcceptConnectPort(&server,listener,0,&local,settings,&cookie,&m,0,1) ||
        !server) {
        error = 0xc00500b5;
        goto release;
    }
    if (KeWaitForSingleObject(state.ready,0,0,0,&bound) || state.ready_status ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,&attr,&poll) ||
        size != sizeof(m) || m.type != 1 || m.payload != 0x6124 ||
        !m.id || !m.callback || attr.valid != attr.allocated ||
        attr.port != &cookie || attr.id != m.id || attr.callback != m.callback ||
        m.pid != state.pid || m.tid != state.tid || !m.tid ||
        m.tid == PsGetCurrentThreadId()) {
        error = 0xc00500b6;
        goto release;
    }
    if (reference_sender(server,&m,&held) || held != state.process ||
        PsGetProcessId(held) != m.pid || PsGetProcessServerSilo(held) ||
        PsGetProcessCreateTimeQuadPart(held) != (int64_t)system_created)
        error = 0xc00500b7;
release:
    KeSetEvent(state.release,0,0);
    if (!error && scenario == race_reply)
        raced = ZwAlpcSendWaitReceivePort(server,0x10000,&m,0,0,0,0,0);
    if (!error && scenario == race_lookup)
        raced = reference_sender(server,&m,&opened);

    /* A deadline failure still requires rundown before returning stack
     * storage or unloading the worker code. Both worker waits are bounded. */
    if (ZwWaitForSingleObject(thread,0,&bound)) {
        const int64_t retry_delay = -100000; /* 10 ms */
        if (!error)
            error = 0xc00500b8;
        while (ZwWaitForSingleObject(thread,0,0))
            KeDelayExecutionThread(0,0,&retry_delay);
    }
    if (!error && (state.status || (raced && raced != 0xc0000702) ||
        (scenario == race_lookup && (raced ? opened != 0 : opened != held))))
        error = 0xc00500b9;

    /* The retained thread handle keeps the terminated ETHREAD alive.
     * Its system process has not exited. */
    if (!error && scenario == retain_thread &&
        (reference_sender(server,&m,&opened) || opened != held ||
         ZwAlpcDisconnectPort(state.client,0)))
        error = 0xc00500ba;
    if (!error && (ZwAlpcDisconnectPort(state.client,0) != 0xc0000037 ||
        reference_sender(server,&m,&stale) != 0xc0000702 ||
        ZwAlpcSendWaitReceivePort(server,0x10000,&m,0,0,0,0,0) != 0xc0000702 ||
        ZwAlpcQueryInformationMessage(listener,&m,2,0,0,0) != 0xc0000702 ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&poll) != 0x102))
        error = 0xc00500bb;
    if (ZwClose(thread) && !error)
        error = 0xc00500bc;
    if (state.client && ZwClose(state.client) && !error)
        error = 0xc00500bd;
    if (!error && (ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,&attr,&poll) ||
        m.type != 5 || size != sizeof(m) || m.payload != system_created ||
        attr.valid != attr.allocated || attr.port != &cookie ||
        ZwAlpcSendWaitReceivePort(listener,0,0,0,&m,&size,0,&poll) != 0x102))
        error = 0xc00500be;
    if (server && ZwClose(server) && !error)
        error = 0xc00500bf;
    if (!error && (PsGetProcessId(held) != state.pid ||
        PsGetProcessCreateTimeQuadPart(held) != (int64_t)system_created))
        error = 0xc00500c0;
    if (stale)
        ObfDereferenceObject(stale);
    if (opened)
        ObfDereferenceObject(opened);
    if (held)
        ObfDereferenceObject(held);
    return error;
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
        for (unsigned mode=0; !s && mode<3; ++mode)
            s = asynchronous(i,mode);
    for (unsigned i=0; !s && i<4; ++i)
        s = pending_close(i);
    if (!s)
        s = sender_lifetime(retain_thread);
    for (unsigned i=0; !s && i<8; ++i) {
        s = sender_lifetime(race_reply);
        if (!s)
            s = sender_lifetime(race_lookup);
    }
    if (!s)
        s = alert_wait();
    if (ZwClose(listener) && !s)
        s = 0xc0050004;
    return s;
}
