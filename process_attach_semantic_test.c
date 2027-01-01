typedef unsigned long ULONG;
typedef long NTSTATUS;

struct kapc_state_test {
    unsigned char bytes[0x30];
};

struct driver_object_prefix {
    unsigned char prefix[0x68];
    void (*unload)(void *);
};

extern void *IoGetCurrentProcess(void);
extern void KeStackAttachProcess(void *process, struct kapc_state_test *state);
extern void KeUnstackDetachProcess(struct kapc_state_test *state);

extern void *KeGetCurrentThread(void);
extern void *PsGetHostSilo(void);
extern void *PsGetCurrentSilo(void);
extern void *PsGetCurrentServerSilo(void);
extern void *PsAttachSiloToCurrentThread(void *);
extern void PsDetachSiloFromCurrentThread(void *);

/* Target job records supplied by the test caller. The attach API borrows
 * the pointer, and only the server lookup walks the parent chain. */
struct job_prefix {
    unsigned char prefix[0x430];
    struct job_prefix *parent;
    unsigned char reserved[0x4f8 - 0x438];
    void *server_globals;
};
static struct job_prefix server;
static struct job_prefix child;

static NTSTATUS check_silo(void)
{
    unsigned char *thread = KeGetCurrentThread();
    void *volatile *field = (void *volatile *)(thread + 0x608);
    void *inherit = (void *)-3LL;
    void *outer, *inner, *host;
    NTSTATUS result = 0;

    if (*field != inherit || PsGetHostSilo() || PsGetCurrentSilo() ||
        PsGetCurrentServerSilo())
        return (NTSTATUS)0xc0040010;
    child.parent = &server;
    server.server_globals = &server;
    outer = PsAttachSiloToCurrentThread(&child);
    if (outer != inherit || *field != &child || PsGetCurrentSilo() != &child ||
        PsGetCurrentServerSilo() != &server || PsGetHostSilo())
        result = (NTSTATUS)0xc0040011;
    inner = PsAttachSiloToCurrentThread(0);
    if (inner != &child || *field || PsGetCurrentSilo() || PsGetCurrentServerSilo())
        result = (NTSTATUS)0xc0040012;
    host = PsAttachSiloToCurrentThread(&server);
    if (host || *field != &server || PsGetCurrentServerSilo() != &server)
        result = (NTSTATUS)0xc0040013;
    PsDetachSiloFromCurrentThread(host);
    if (*field)
        result = (NTSTATUS)0xc0040014;
    PsDetachSiloFromCurrentThread(inner);
    if (*field != &child || PsGetCurrentServerSilo() != &server)
        result = (NTSTATUS)0xc0040015;
    PsDetachSiloFromCurrentThread(outer);
    if (*field != inherit || PsGetCurrentSilo() || PsGetCurrentServerSilo())
        result = (NTSTATUS)0xc0040016;
    return result;
}

static void attach_test_unload(void *driver)
{
    (void)driver;
}

static void (*volatile attach_test_unload_pointer)(void *) = attach_test_unload;

NTSTATUS DriverEntry(struct driver_object_prefix *driver, void *registry_path)
{
    struct kapc_state_test first = {{0}};
    struct kapc_state_test second = {{0}};
    volatile unsigned long long *first_process =
        (volatile unsigned long long *)(first.bytes + 0x20);
    volatile unsigned long long *second_process =
        (volatile unsigned long long *)(second.bytes + 0x20);
    void *current = IoGetCurrentProcess();

    (void)registry_path;
    driver->unload = attach_test_unload_pointer;
    if (!current)
        return (NTSTATUS)0xc0040001;
    KeStackAttachProcess(current, &first);
    if (*first_process != 1 || *second_process != 0)
        return (NTSTATUS)0xc0040002;
    KeStackAttachProcess(current, &second);
    if (*first_process != 1 || *second_process != 1)
        return (NTSTATUS)0xc0040003;
    KeUnstackDetachProcess(&second);
    if (*first_process != 1 || *second_process != 1)
        return (NTSTATUS)0xc0040004;
    KeUnstackDetachProcess(&first);
    if (*first_process != 1)
        return (NTSTATUS)0xc0040005;
    return check_silo();
}
