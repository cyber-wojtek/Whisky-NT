#include <stdint.h>

typedef uint32_t NTSTATUS;

struct unicode_string {
    uint16_t length;
    uint16_t maximum_length;
    const uint16_t *buffer;
};

struct silo_monitor_registration {
    uint8_t version;
    uint8_t notify_host;
    uint8_t new_silos_only;
    const struct unicode_string *name;
    NTSTATUS (*create)(void *);
    void (*terminate)(void *);
};

__declspec(dllimport) void *PsGetHostSilo(void);
__declspec(dllimport) void *PsGetCurrentServerSilo(void);
__declspec(dllimport) NTSTATUS PsRegisterSiloMonitor(
    const struct silo_monitor_registration *, void **);
__declspec(dllimport) NTSTATUS PsStartSiloMonitor(void *);
__declspec(dllimport) void PsUnregisterSiloMonitor(void *);
__declspec(dllimport) uint32_t PsGetSiloMonitorContextSlot(void *);
__declspec(dllimport) NTSTATUS PsCreateSiloContext(
    void *, uint32_t, uint32_t, void (*)(void *), void **);
__declspec(dllimport) NTSTATUS PsInsertPermanentSiloContext(
    void *, uint32_t, void *);
__declspec(dllimport) NTSTATUS PsGetPermanentSiloContext(
    void *, uint32_t, void **);
__declspec(dllimport) void PsReferenceSiloContext(void *);
__declspec(dllimport) void PsDereferenceSiloContext(void *);
__declspec(dllimport) void KeInitializeEvent(void *, uint32_t, uint8_t);
__declspec(dllimport) int32_t KeSetEvent(void *, int32_t, uint8_t);
__declspec(dllimport) NTSTATUS KeWaitForSingleObject(
    void *, uint32_t, uint8_t, uint8_t, const int64_t *);
__declspec(dllimport) uint16_t *wcschr(const uint16_t *, uint16_t);
__declspec(dllimport) int _wcsnicmp(const uint16_t *, const uint16_t *, uint64_t);
__declspec(dllimport) NTSTATUS RtlInitializeSid(void *, const uint8_t *, uint8_t);
__declspec(dllimport) uint32_t RtlLengthRequiredSid(uint32_t);
__declspec(dllimport) uint32_t RtlLengthSid(const void *);
__declspec(dllimport) uint32_t *RtlSubAuthoritySid(void *, uint32_t);
__declspec(dllimport) NTSTATUS RtlCreateAcl(void *, uint32_t, uint32_t);
__declspec(dllimport) NTSTATUS RtlAddAccessAllowedAce(
    void *, uint32_t, uint32_t, const void *);
__declspec(dllimport) NTSTATUS RtlCreateSecurityDescriptor(void *, uint32_t);
__declspec(dllimport) NTSTATUS RtlGetDaclSecurityDescriptor(
    const void *, uint8_t *, void **, uint8_t *);
__declspec(dllimport) NTSTATUS RtlGetOwnerSecurityDescriptor(
    const void *, void **, uint8_t *);
__declspec(dllimport) NTSTATUS RtlSetDaclSecurityDescriptor(
    void *, uint8_t, const void *, uint8_t);
__declspec(dllimport) NTSTATUS RtlSetSaclSecurityDescriptor(
    void *, uint8_t, const void *, uint8_t);
__declspec(dllimport) NTSTATUS RtlSetOwnerSecurityDescriptor(
    void *, const void *, uint8_t);
__declspec(dllimport) NTSTATUS RtlSetGroupSecurityDescriptor(
    void *, const void *, uint8_t);
__declspec(dllimport) uint32_t RtlLengthSecurityDescriptor(const void *);
__declspec(dllimport) NTSTATUS RtlAbsoluteToSelfRelativeSD(
    const void *, void *, uint32_t *);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);
__declspec(dllimport) NTSTATUS SeConvertStringSecurityDescriptorToSecurityDescriptor(
    const uint16_t *, uint32_t, void **, uint32_t *);
__declspec(dllimport) NTSTATUS IoCreateDeviceSecure(
    void *, uint32_t, const struct unicode_string *, uint32_t, uint32_t,
    uint8_t, const struct unicode_string *, const void *, void **);
__declspec(dllimport) void IoDeleteDevice(void *);

static NTSTATUS verify_secure_device(void *driver)
{
    static const uint16_t policy[] = u"O:SYG:BAD:P(A;OICI;GRGW;;;S-1-15-3-1024-1221526253)";
    static const struct unicode_string sddl = {
        sizeof(policy) - 2, sizeof(policy), policy
    };
    void *device = driver;
    void *descriptor = 0;
    uint32_t size = 0;
    const uint32_t *relative;
    const uint32_t *acl;
    int valid;

    NTSTATUS status;

    if (IoCreateDeviceSecure(driver, 0, 0, 0x22, 0, 0, &sddl, 0, &device) !=
        0xc000000d || device)
        return 0xe0010001;
    if (SeConvertStringSecurityDescriptorToSecurityDescriptor(
            policy, 2, &descriptor, &size) != 0xc0070519)
        return 0xe0010002;
    status = SeConvertStringSecurityDescriptorToSecurityDescriptor(
        policy, 1, &descriptor, &size);
    if (status)
        return status;
    relative = descriptor;
    acl = relative + relative[4] / 4;
    status = size == 84 ? 0 : 0xe0020000 | size;
    if (!status && relative[0] != 0x90040001)
        status = 0xe0030000 | (relative[0] >> 16);
    if (!status && (relative[1] != 56 || relative[2] != 68 || relative[4] != 20))
        status = 0xe0040000 | relative[1];
    if (!status && (acl[0] != 0x00240002 || acl[1] != 1 || acl[2] != 0x001c0300))
        status = 0xe0050000 | (acl[2] >> 16);
    if (!status && (acl[3] != 0xc0000000 || acl[6] != 3 || acl[7] != 1024 ||
                    acl[8] != 1221526253))
        status = 0xe0010003;
    ExFreePoolWithTag(descriptor, 0);
    if (status)
        return status;
    status = IoCreateDeviceSecure(driver, 16, 0, 0x22, 0x180, 1,
                                  &sddl, 0, &device);
    if (status)
        return status;
    relative = *(const uint32_t **)((uint8_t *)device + 0x110);
    valid = relative && relative[0] == 0x900c0001 && relative[4] == 20 &&
        *(const uint32_t *)((const uint8_t *)device + 0x34) == 0x180 &&
        (*(const uint32_t *)((const uint8_t *)device + 0x30) & 0x48) == 0x48;
    IoDeleteDevice(device);
    return valid ? 0 : 0xe0010004;
}

static int verify_security_descriptor(uint32_t *acl, uint32_t *sid)
{
    uint64_t absolute[5];
    uint32_t relative[36];
    uint32_t length = 0;
    void *value = absolute;
    uint8_t present = 1, defaulted = 1;

    if (RtlCreateSecurityDescriptor(absolute, 2) != 0xc0000058 ||
        RtlCreateSecurityDescriptor(absolute, 1) ||
        RtlGetDaclSecurityDescriptor(absolute, &present, &value, &defaulted) ||
        present || value != absolute || !defaulted ||
        RtlSetOwnerSecurityDescriptor(absolute, sid, 1) ||
        RtlSetGroupSecurityDescriptor(absolute, sid, 0) ||
        RtlSetSaclSecurityDescriptor(absolute, 1, acl, 0) ||
        RtlSetDaclSecurityDescriptor(absolute, 1, acl, 1) ||
        RtlLengthSecurityDescriptor(absolute) != 160 ||
        RtlAbsoluteToSelfRelativeSD(absolute, 0, &length) != 0xc0000023 ||
        length != 140)
        return 0;
    length = sizeof(relative);
    if (RtlAbsoluteToSelfRelativeSD(absolute, relative, &length) ||
        length != sizeof(relative) || relative[0] != 0x801d0001 ||
        relative[1] != 116 || relative[2] != 128 ||
        relative[3] != 20 || relative[4] != 68 ||
        RtlLengthSecurityDescriptor(relative) != 140 ||
        RtlGetOwnerSecurityDescriptor(relative, &value, &defaulted) ||
        value != relative + 29 || !defaulted ||
        RtlSetDaclSecurityDescriptor(relative, 0, 0, 0) != 0xc0000079 ||
        RtlAbsoluteToSelfRelativeSD(relative, absolute, &length) != 0xc00000e7)
        return 0;
    return 1;
}

static uint64_t cleanup_event[3];
static void *monitor;
static uint32_t slot;
static unsigned int creates, terminates;
static volatile unsigned int cleanups;
static int callback_mismatch;

static void cleanup_context(void *body)
{
    cleanups = *(const uint32_t *)body;
    KeSetEvent(cleanup_event, 0, 0);
}

static NTSTATUS create_context(void *silo)
{
    void *body;
    NTSTATUS status;

    if (silo || PsGetCurrentServerSilo())
        return 0xc000000d;
    if (++creates == 1)
        return 0xc0000022;
    status = PsCreateSiloContext(silo, sizeof(uint32_t), 0x200,
                                 cleanup_context, &body);
    if (status)
        return status;
    *(uint32_t *)body = 1;
    status = PsInsertPermanentSiloContext(silo, slot, body);
    if (!status && PsInsertPermanentSiloContext(silo, slot, body) != 0xc00000bb)
        callback_mismatch = 1;
    PsDereferenceSiloContext(body);
    return status;
}

static void terminate_context(void *silo)
{
    void *body;
    NTSTATUS status = PsGetPermanentSiloContext(silo, slot, &body);

    ++terminates;
    if (silo || (terminates == 1 && (status != 0xc0000225 || body)) ||
        (terminates == 2 && (status || !body || *(uint32_t *)body != 1)))
        callback_mismatch = 1;
}

static void unload(void *driver)
{
    (void)driver;
}

NTSTATUS DriverEntry(void *driver, void *registry_path)
{
    static const uint16_t name_buffer[] = {'S', 'i', 'l', 'o'};
    static const uint16_t wide_string[] = {'a', 0x03a9, 'a', 0};
    static const uint16_t upper_string[] = {'A', 0x03a9, 'A', 0};
    static const uint16_t differing_string[] = {'a', 0x03c9, 'a', 0};
    static const struct unicode_string name = {
        sizeof(name_buffer), sizeof(name_buffer), name_buffer
    };
    struct silo_monitor_registration registration = {
        1, 1, 1, &name, create_context, terminate_context
    };
    const int64_t timeout = -10000000;
    static const uint8_t authority[6] = {0, 0, 0, 0, 0, 5};
    uint32_t sid[17];
    uint32_t acl[13];
    void *body = driver;
    void *context = 0;
    NTSTATUS result = 0xc0000001;

    (void)registry_path;
    sid[2] = 0x12345678;
    if (RtlInitializeSid(sid, authority, 1) ||
        RtlLengthSid(sid) != 12 || RtlLengthRequiredSid(15) != sizeof(sid) ||
        RtlLengthRequiredSid(0x3ffffff8) != UINT32_MAX ||
        RtlInitializeSid(sid, authority, 16) != 0xc000000d ||
        RtlSubAuthoritySid(sid, 0) != &sid[2] || sid[2] != 0x12345678 ||
        sid[0] != 0x101 || sid[1] != 0x05000000)
        return result;
    acl[12] = UINT32_MAX;
    if (RtlCreateAcl(acl, 7, 2) != 0xc0000023 ||
        RtlCreateAcl(acl, sizeof(acl) - 1, 3) ||
        acl[0] != 0x00300003 || acl[1] || acl[12] != 0xff000000 ||
        RtlAddAccessAllowedAce(acl, 5, 0x12, sid) != 0xc0000059 ||
        RtlAddAccessAllowedAce(acl, 2, 0x12, 0) != 0xc0000078 ||
        RtlAddAccessAllowedAce(acl, 4, 0x12, sid) || acl[1] != 1 ||
        acl[0] != 0x00300004 || acl[2] != 0x00140000 ||
        acl[3] != 0x12 || acl[6] != 0x12345678 ||
        RtlAddAccessAllowedAce(acl, 2, 0x34, sid) || acl[1] != 2 ||
        RtlAddAccessAllowedAce(acl, 2, 0x56, sid) != 0xc0000099 ||
        acl[1] != 2 || acl[8] != 0x34 ||
        !verify_security_descriptor(acl, sid))
        return result;
    result = verify_secure_device(driver);
    if (result)
        return result;
    result = 0xc0000001;
    if (wcschr(wide_string, 'a') != wide_string ||
        wcschr(wide_string, 0x03a9) != wide_string + 1 ||
        wcschr(wide_string, 0) != wide_string + 3 ||
        wcschr(wide_string, 'q') ||
        _wcsnicmp(0, 0, 0) ||
        _wcsnicmp(wide_string, upper_string, 5) ||
        _wcsnicmp(wide_string, differing_string, 1) ||
        _wcsnicmp(wide_string, differing_string, 2) != -0x20)
        return result;
    if (PsGetHostSilo() || PsGetCurrentServerSilo() ||
        PsGetPermanentSiloContext(0, 288, &body) != 0xc000000d || body ||
        PsCreateSiloContext(0, 1, 0, 0, &body) != 0xc000000d || body)
        return result;
    registration.version = 0;
    if (PsRegisterSiloMonitor(&registration, &body) != 0xc000000d || body)
        return result;
    registration.version = 1;
    KeInitializeEvent(cleanup_event, 0, 0);
    if (PsRegisterSiloMonitor(&registration, &monitor))
        return result;
    slot = PsGetSiloMonitorContextSlot(monitor);
    if (PsStartSiloMonitor(monitor) != 0xc0000022 || creates != 1 ||
        terminates != 1 || PsStartSiloMonitor(monitor) || creates != 2 ||
        PsStartSiloMonitor(monitor) || creates != 2 ||
        PsGetPermanentSiloContext(0, slot, &context) || !context)
        goto retire;
    PsReferenceSiloContext(context);
    result = 0;
retire:
    PsUnregisterSiloMonitor(monitor);
    if (result)
        return result;
    if (callback_mismatch || terminates != 2 || cleanups ||
        PsGetPermanentSiloContext(0, slot, &body) != 0xc0000225 || body)
        result = 0xc0000001;
    PsDereferenceSiloContext(context);
    if (KeWaitForSingleObject(cleanup_event, 0, 0, 0, &timeout) ||
        cleanups != 1 || result)
        return 0xc0000001;
    if (PsRegisterSiloMonitor(&registration, &monitor))
        return 0xc0000001;
    result = PsGetSiloMonitorContextSlot(monitor) == slot ? 0 : 0xc0000001;
    PsUnregisterSiloMonitor(monitor);
    if (terminates != 2)
        return 0xc0000001;
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload;
    return result;
}
