// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
#include <stddef.h>

typedef int32_t NTSTATUS;
typedef void (*interface_reference)(void *);
typedef uint32_t (*config_transfer)(void *, uint32_t, uint32_t, void *, uint32_t, uint32_t);
struct pci_root_capability {
    uint32_t secondary_interface;
    uint8_t bus_capabilities_found;
    uint32_t current_speed_and_mode;
    uint32_t supported_speeds_and_modes;
    uint8_t device_id_messaging_capable;
    uint32_t secondary_bus_width;
    uint32_t osc_feature_support;
    uint32_t osc_control_request;
    uint32_t osc_control_granted;
};
struct pci_interface {
    uint16_t size;
    uint16_t version;
    void *context;
    interface_reference reference;
    interface_reference dereference;
    config_transfer read;
    config_transfer write;
    void (*pin_to_line)(void *, void *);
    void (*line_to_pin)(void *, void *, const void *);
    void (*capability)(void *, struct pci_root_capability *);
    void (*wake_control)(void *, uint8_t);
    void (*prepare_resume)(void *);
    uint64_t guard;
};
__declspec(dllimport) void *IoAllocateIrp(uint8_t, uint8_t);
__declspec(dllimport) void IoFreeIrp(void *);
__declspec(dllimport) NTSTATUS IofCallDriver(void *, void *);
__declspec(dllimport) uint32_t HalGetBusDataByOffset(uint32_t, uint32_t, uint32_t, void *, uint32_t, uint32_t);
__declspec(dllimport) uint8_t KeRaiseIrqlToDpcLevel(void);
__declspec(dllimport) void KeLowerIrql(uint8_t);
__declspec(dllimport) void ExFreePoolWithTag(void *, uint32_t);
__declspec(dllimport) uint64_t RtlCmDecodeMemIoResource(const void *, uint64_t *);

__declspec(dllimport) NTSTATUS IoCreateDevice(void *, uint32_t, void *, uint32_t, uint32_t, uint8_t, void **);
__declspec(dllimport) void *IoAttachDeviceToDeviceStack(void *, void *);
__declspec(dllimport) void IoDetachDevice(void *);
__declspec(dllimport) void IoDeleteDevice(void *);
__declspec(dllimport) void *ExAllocatePoolWithTag(uint32_t, uint64_t, uint32_t);
__declspec(dllimport) uint32_t DbgPrintEx(uint32_t, uint32_t, const char *, ...);
static void *fixture_pdo;
static void *fixture_lower;
static uint32_t filter_count;
static NTSTATUS filter_error;

static NTSTATUS filter_complete(void *device, void *irp, void *context)
{
    (void)device;
    ++filter_count;
    uint8_t *input = context;
    uint8_t *reported = *(void **)((uint8_t *)irp + 0x38);
    if (!input || reported != input || *(NTSTATUS *)((uint8_t *)irp + 0x30))
        filter_error = (NTSTATUS)0xc0020497;
#ifdef WHISKY_RESOURCE_FILTER_FAIL
    *(NTSTATUS *)((uint8_t *)irp + 0x30) = (NTSTATUS)0xc0000001;
#else
    if (!filter_error) {
        uint32_t size = *(uint32_t *)input;
        uint8_t *replacement = ExAllocatePoolWithTag(1, size, 0x52746c46);
        if (!replacement)
            filter_error = (NTSTATUS)0xc000009a;
        else {
            for (uint32_t index = 0; index < size; ++index)
                replacement[index] = input[index];
            ExFreePoolWithTag(input, 0);
            *(void **)((uint8_t *)irp + 0x38) = replacement;
        }
    }
#endif
    if (filter_error)
        *(NTSTATUS *)((uint8_t *)irp + 0x30) = filter_error;
    return 0;
}

static NTSTATUS dispatch(void *device, void *irp)
{
    uint8_t *stack = *(uint8_t **)((uint8_t *)irp + 0xb8);
    if (stack[0] == 0x1b && stack[1] == 0x0d) {
        uint8_t *next = stack - 0x48;
        if (*(void **)(stack + 8) != *(void **)((uint8_t *)irp + 0x38))
            filter_error = (NTSTATUS)0xc0020498;
        for (unsigned index = 0; index < 0x38; ++index)
            next[index] = stack[index];
        next[3] = 0xe0;
        *(void **)(next + 0x38) = (void *)filter_complete;
        *(void **)(next + 0x40) = *(void **)(stack + 8);
        return IofCallDriver(fixture_lower, irp);
    }
    if (stack[0] == 0x1b && stack[1] == 0) {
        void *extension = *(void **)((uint8_t *)fixture_pdo + 0x138);
        uint8_t *node = *(void **)((uint8_t *)extension + 0x28);
        void *raw = *(void **)(stack + 8);
        void *translated = *(void **)(stack + 0x10);
        NTSTATUS status = filter_error;
        if (filter_count != 1 || !raw || !translated || raw == translated ||
            raw != *(void **)(node + 0x1a0) ||
            translated != *(void **)(node + 0x1a8) ||
            *(uint32_t *)(node + 0x12c) != 0x305 ||
            *(uint32_t *)(node + 0x9c) != 1)
            status = (NTSTATUS)0xc0020499;
        DbgPrintEx(77, 0, "resource fixture StartDevice status=%08x filters=%u raw=%p translated=%p\n",
                   status, filter_count, raw, translated);
        if (status) {
            /* This failure must reach the manager, rather than its
             * intentionally nonfatal resource-filter fallback. */
            *(NTSTATUS *)((uint8_t *)irp + 0x30) = status;
            extern __declspec(dllimport) void IofCompleteRequest(void *, uint8_t);
            IofCompleteRequest(irp, 0);
            return status;
        }
    }
    ++*(uint8_t *)((uint8_t *)irp + 0x43);
    *(void **)((uint8_t *)irp + 0xb8) = stack + 0x48;
    NTSTATUS status = IofCallDriver(fixture_lower, irp);
    (void)device;
    return status;
}

static NTSTATUS verify_resources(void *pdo)
{
    void *extension = *(void **)((uint8_t *)pdo + 0x138);
    uint8_t *node = *(void **)((uint8_t *)extension + 0x28);
    uint8_t *boot = *(void **)(node + 0x220);
    uint8_t *requirements = *(void **)(node + 0x1b8);
    if (!boot || !requirements || *(uint32_t *)boot != 1 ||
        *(uint32_t *)(requirements + 28) != 1)
        return (NTSTATUS)0xc0020490;
    uint32_t count = *(uint32_t *)(boot + 16);
    if (!count || *(uint32_t *)(requirements + 36) != count ||
        *(uint32_t *)requirements != 40 + count * 32)
        return (NTSTATUS)0xc0020491;
    for (uint32_t index = 0; index < count; ++index) {
        uint8_t *cm = boot + 20 + index * 20;
        uint8_t *io = requirements + 40 + index * 32;
        if (cm[0] != io[1] || cm[1] != io[2] ||
            *(uint16_t *)(cm + 2) != *(uint16_t *)(io + 4))
            return (NTSTATUS)0xc0020492;
        if (cm[0] == 6) {
            if (*(uint32_t *)(cm + 4) != *(uint32_t *)(io + 12) ||
                *(uint32_t *)(cm + 8) != *(uint32_t *)(io + 8))
                return (NTSTATUS)0xc0020493;
        } else {
            uint64_t start;
            uint64_t length = RtlCmDecodeMemIoResource(cm, &start);
            if ((cm[0] != 1 && cm[0] != 3 && cm[0] != 7) || !length ||
                *(uint64_t *)(io + 16) != start ||
                *(uint64_t *)(io + 24) != start + length - 1)
                return (NTSTATUS)0xc0020494;
        }
    }
    for (unsigned minor = 0x0a; minor <= 0x0b; ++minor) {
        void *irp = IoAllocateIrp(*(uint8_t *)((uint8_t *)pdo + 0x4c), 0);
        if (!irp)
            return (NTSTATUS)0xc000009a;
        uint8_t *stack = *(uint8_t **)((uint8_t *)irp + 0xb8) - 0x48;
        stack[0] = 0x1b;
        stack[1] = minor;
        *(NTSTATUS *)((uint8_t *)irp + 0x30) = (NTSTATUS)0xc00000bb;
        NTSTATUS status = IofCallDriver(pdo, irp);
        uint8_t *output = *(void **)((uint8_t *)irp + 0x38);
        uint8_t *expected = minor == 0x0a ? boot : requirements;
        uint32_t size = minor == 0x0a ? 20 + count * 20 : *(uint32_t *)requirements;
        if (status || !output || output == expected)
            status = (NTSTATUS)0xc0020495;
        for (uint32_t index = 0; !status && index < size; ++index) {
            if (output[index] != expected[index])
                status = (NTSTATUS)0xc0020496;
        }
        if (output)
            ExFreePoolWithTag(output, 0);
        IoFreeIrp(irp);
        if (status)
            return status;
    }
    return 0;
}

static NTSTATUS add_device(void *, void *);
static volatile uintptr_t relocation_anchor = (uintptr_t)&add_device;
static NTSTATUS query(void *pdo, const void *guid, uint16_t size,
                      uint16_t version, struct pci_interface *output)
{
    void *irp = IoAllocateIrp(*(uint8_t *)((uint8_t *)pdo + 0x4c), 0);
    if (!irp)
        return (NTSTATUS)0xc000009a;
    uint8_t *stack = *(uint8_t **)((uint8_t *)irp + 0xb8) - 0x48;
    stack[0] = 0x1b;
    stack[1] = 8;
    *(const void **)(stack + 8) = guid;
    *(uint16_t *)(stack + 0x10) = size;
    *(uint16_t *)(stack + 0x12) = version;
    *(void **)(stack + 0x18) = output;
    *(NTSTATUS *)((uint8_t *)irp + 0x30) = (NTSTATUS)0xc00000bb;
    NTSTATUS status = IofCallDriver(pdo, irp);
    if (status >= 0)
        status = *(NTSTATUS *)((uint8_t *)irp + 0x30);
    IoFreeIrp(irp);
    return status;
}
static NTSTATUS add_device(void *driver, void *pdo)
{
    static const uint8_t guids[2][16] = {
        {0x81,0x82,0x6b,0x49,0x25,0x6f,0xd0,0x11,0xbe,0xaf,0x08,0,0x2b,0xe2,9,0x2f},
        {0x66,0xe9,0x94,0xde,0xff,0xfd,0x9c,0x4c,0x99,0x98,0x67,0x47,0xb1,0x50,0xe7,0x4c}
    };
    static const uint16_t sizes[] = {0, 0x3f, 0x40, 0x47, 0x48, 0x4f, 0x50, 0x57, 0x58, 0x60};
    struct pci_interface first;
    uint8_t *raw = (uint8_t *)&first;
    (void)driver;
    NTSTATUS resource_status = verify_resources(pdo);
    if (resource_status)
        return resource_status;
    for (unsigned g = 0; g < 2; ++g) {
        for (unsigned v = 0; v < 4; ++v) {
            for (unsigned s = 0; s < sizeof(sizes)/sizeof(sizes[0]); ++s) {
                struct pci_interface interface;
                uint8_t *bytes = (uint8_t *)&interface;
                for (unsigned i = 0; i < sizeof(interface); ++i)
                    bytes[i] = 0xa5;
                NTSTATUS status = query(pdo, guids[g], sizes[s], v, &interface);
                NTSTATUS expected = sizes[s] < 0x40 ? (NTSTATUS)0xc000000d :
                    v > 2 ? (NTSTATUS)0xc00000bb : 0;
                if (status != expected)
                    return (NTSTATUS)(0xc0020400 + g * 0x40 + v * 0x10 + s);
                if (status < 0) {
                    for (unsigned i = 0; i < sizeof(interface); ++i)
                        if (bytes[i] != 0xa5)
                            return (NTSTATUS)0xc0020480;
                    continue;
                }
                uint16_t copied = sizes[s] < 0x48 ? 0x40 : sizes[s] < 0x50 ? 0x48 : sizes[s] < 0x58 ? 0x50 : 0x58;
                for (unsigned i = copied; i < sizeof(interface); ++i)
                    if (bytes[i] != 0xa5)
                        return (NTSTATUS)0xc0020481;
                if (interface.size != (sizes[s] < 0x48 ? 0x40 : 0x48) ||
                    interface.version != 2 || !interface.context ||
                    !interface.reference || !interface.dereference ||
                    !interface.read || !interface.write ||
                    !interface.pin_to_line || !interface.line_to_pin)
                    return (NTSTATUS)0xc0020482;
                interface.reference(interface.context);
                interface.dereference(interface.context);
                interface.dereference(interface.context);
            }
        }
    }
    for (unsigned i = 0; i < sizeof(first); ++i)
        raw[i] = 0;
    if (query(pdo, guids[0], 0x58, 1, &first))
        return (NTSTATUS)0xc0020483;
    struct pci_interface second;
    if (query(pdo, guids[1], 0x58, 2, &second)) {
        first.dereference(first.context);
        return (NTSTATUS)0xc0020484;
    }
    NTSTATUS status = 0;
    uint32_t actual = 0, reference = 0;
    if (first.read != second.read || first.write != second.write ||
        first.context != second.context || !first.capability ||
        first.wake_control || !first.prepare_resume ||
        HalGetBusDataByOffset(4, 0, 0, &reference, 0, 4) != 4 ||
        first.read(first.context, 0, 0, &actual, 0, 4) != 4 || actual != UINT32_MAX ||
        reference == UINT32_MAX)
        status = (NTSTATUS)0xc0020485;
    uint8_t old_irql = KeRaiseIrqlToDpcLevel();
    if (first.read(first.context, 0, 0, &actual, 0, 4) != 4 || actual != UINT32_MAX ||
        first.write(first.context, 0, 0, &actual, 0, 4))
        status = (NTSTATUS)0xc0020486;
    KeLowerIrql(old_irql);
    uint8_t absent[8];
    for (unsigned index = 0; index < sizeof(absent); ++index)
        absent[index] = 0xa5;
    /* The Q35 laboratory has no function at 00:04.0. A raw bus probe
     * still transfers the hardware's all-ones response. */
    if (first.read(first.context, 0, 4, absent + 1, 0, 4) != 4 ||
        absent[0] != 0xa5 || absent[5] != 0xa5 ||
        absent[1] != 0xff || absent[2] != 0xff ||
        absent[3] != 0xff || absent[4] != 0xff ||
        first.read(first.context, 0, 0x100, absent, 0, 4) ||
        first.read(first.context, 0, 0, absent, 4096, 4) ||
        first.read(first.context, 0x1000000, 0, absent, 0, 4) ||
        first.read(first.context, 0, 0, absent, 0, 0))
        status = (NTSTATUS)0xc0020489;
    struct pci_root_capability capability;
    uint8_t *cap = (uint8_t *)&capability;
    for (unsigned i = 0; i < sizeof(capability); ++i)
        cap[i] = 0;
    first.capability(first.context, &capability);
    if (capability.secondary_interface > 3 || capability.osc_control_request ||
        capability.osc_control_granted)
        status = (NTSTATUS)0xc0020487;
    uint32_t data[2] = {0x12345678, 0xabcdef01};
    first.pin_to_line(first.context, data);
    first.line_to_pin(first.context, data, data + 1);
    first.prepare_resume(first.context);
    if (data[0] != 0x12345678 || data[1] != 0xabcdef01)
        status = (NTSTATUS)0xc0020488;
    second.dereference(second.context);
    first.dereference(first.context);
    if (status)
        return status;
    void *fdo = 0;
    status = IoCreateDevice(driver, 0, 0, 0x22, 0, 0, &fdo);
    if (status)
        return status;
    fixture_pdo = pdo;
    fixture_lower = IoAttachDeviceToDeviceStack(fdo, pdo);
    if (!fixture_lower) {
        IoDeleteDevice(fdo);
        return (NTSTATUS)0xc000000e;
    }
    *(uint32_t *)((uint8_t *)fdo + 0x30) &= ~0x80U;
    return 0;
}
NTSTATUS DriverEntry(void *driver, void *registry)
{
    (void)registry;
    void *extension = *(void **)((uint8_t *)driver + 0x30);
    *(void **)((uint8_t *)driver + 0x70 + 0x1b * 8) = (void *)dispatch;
    *(void **)((uint8_t *)extension + 8) = (void *)add_device;
    return relocation_anchor == (uintptr_t)&add_device ? 0 : (NTSTATUS)0xc0000001;
}
