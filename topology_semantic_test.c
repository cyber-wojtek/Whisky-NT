/* SPDX-License-Identifier: GPL-2.0 */
#include <stdint.h>

struct exception_record {
    uint32_t code, flags;
    struct exception_record *nested;
    void *address;
    uint32_t parameter_count, reserved;
    uintptr_t information[15];
};
struct exception_pointers {
    struct exception_record *record;
    void *context;
};

__declspec(dllimport) int32_t HalGetProcessorIdByNtNumber(uint32_t, uint32_t *);
__declspec(dllimport) uint32_t KeGetCurrentProcessorNumberEx(void *);
__declspec(dllimport) uint32_t KeQueryMaximumProcessorCountEx(uint16_t);
__declspec(dllimport) uint32_t KeQueryActiveProcessorCountEx(uint16_t);
__declspec(dllimport) uint64_t KeIpiGenericCall(uint64_t (*)(uint64_t),
                                                uint64_t);
__declspec(dllimport) int32_t IoGetDeviceNumaNode(void *, uint16_t *);
__declspec(dllimport) uint16_t KeQueryHighestNodeNumber(void);
__declspec(dllimport) int32_t IoCreateDevice(void *, uint32_t, void *, uint32_t,
                                             uint32_t, uint8_t, void **);
__declspec(dllimport) int32_t IoReportDetectedDevice(void *, uint32_t, uint32_t,
                                                     uint32_t, void *, void *,
                                                     uint8_t, void **);
__declspec(dllimport) void IoDeleteDevice(void *);

static void unload(void *driver) { (void)driver; }
static void (*volatile unload_pointer)(void *) = unload;
static unsigned fault_count;

static int access_filter(struct exception_pointers *pointers)
{
    const struct exception_record *record = pointers->record;

    if (record->code != 0xc0000005U || record->flags ||
        record->parameter_count != 2 || record->information[0] != 1 ||
        record->information[1] != 1 || !record->address)
        return 0;
    ++fault_count;
    return 1;
}

static int verify_pdo(void *pdo)
{
    /* The implementation declares the complete target DEVICE_NODE. The
     * fixture changes its documented-by-binary fields to exercise each
     * branch independently of a particular bus driver's enumeration. */
    unsigned char *extension = *(void **)((unsigned char *)pdo + 0x138);
    unsigned char *node = *(void **)(extension + 0x28);
    uint32_t *flags = (uint32_t *)(node + 0x18c);
    uint32_t *numa_index = (uint32_t *)(node + 0x294);
    const uint32_t indices[] = {0, 1, 0xffff, 0x12345678, 0xfffffffd};
    uint16_t result;
    uint32_t saved_flags = *flags;
    uint32_t saved_index = *numa_index;
    int error = 0;

    for (unsigned index = 0; index < sizeof(indices) / sizeof(indices[0]);
         ++index) {
        *numa_index = indices[index];
        result = 0x5a5a;
        if (IoGetDeviceNumaNode(pdo, &result) ||
            result != (uint16_t)indices[index]) {
            error = 1;
            goto restore;
        }
    }
    for (unsigned index = 0; index < 2; ++index) {
        int32_t expected = KeQueryHighestNodeNumber() ? (int32_t)0xc0000225 : 0;

        *numa_index = UINT32_MAX - index;
        result = 0x5a5a;
        if (IoGetDeviceNumaNode(pdo, &result) != expected ||
            result != (expected ? 0x5a5a : 0)) {
            error = 2;
            goto restore;
        }
        if (expected &&
            IoGetDeviceNumaNode(pdo, (uint16_t *)(uintptr_t)1) != expected) {
            error = 3;
            goto restore;
        }
    }
    *numa_index = 7;
    *flags = saved_flags | 0x20000;
    result = 0x5a5a;
    if (IoGetDeviceNumaNode(pdo, &result) != (int32_t)0xc000000d ||
        result != 0x5a5a ||
        IoGetDeviceNumaNode(pdo, (uint16_t *)(uintptr_t)1) !=
            (int32_t)0xc000000d) {
        error = 4;
        goto restore;
    }
    *flags = saved_flags;
    __try {
        IoGetDeviceNumaNode(pdo, (uint16_t *)(uintptr_t)1);
    } __except (access_filter(_exception_info())) {
    }
    if (fault_count != 1)
        error = 5;
restore:
    *flags = saved_flags;
    *numa_index = saved_index;
    return error;
}

static volatile uint32_t ipi_errors;
static volatile uint32_t ipi_calls;

static uint32_t cpuid_apic_id(void)
{
    uint32_t maximum, a, b, c, d;

    __asm__ volatile("cpuid"
                     : "=a"(maximum), "=b"(b), "=c"(c), "=d"(d)
                     : "a"(0), "c"(0));
    if (maximum >= 0xb) {
        __asm__ volatile("cpuid"
                         : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                         : "a"(0xb), "c"(0));
        if (b)
            return d;
    }
    __asm__ volatile("cpuid"
                     : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                     : "a"(1), "c"(0));
    return b >> 24;
}

static uint64_t processor_callback(uint64_t argument)
{
    uint32_t index = KeGetCurrentProcessorNumberEx(0);
    uint32_t id = UINT32_MAX;

    (void)argument;
    if (HalGetProcessorIdByNtNumber(index, &id) || id != cpuid_apic_id())
        __atomic_fetch_add(&ipi_errors, 1, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&ipi_calls, 1, __ATOMIC_SEQ_CST);
    return 0;
}

static int verify_processors(void)
{
    uint32_t maximum = KeQueryMaximumProcessorCountEx(0xffff);
    uint32_t ids[128];
    uint32_t id = 0x5a5a5a5a;

    if (maximum > sizeof(ids) / sizeof(ids[0]))
        return 1;
    if (HalGetProcessorIdByNtNumber(UINT32_MAX, &id) != (int32_t)0xc000000d ||
        id != 0x5a5a5a5a ||
        HalGetProcessorIdByNtNumber(0x500, (uint32_t *)(uintptr_t)1) !=
            (int32_t)0xc000000d)
        return 2;
#ifdef WHISKY_TEST_UNSTARTED_PROCESSORS
    /* This laboratory variant requires a cold maxcpus boot, contiguous
     * initial CPU indexes, and additional present CPUs that never started. */
    uint32_t started = KeQueryActiveProcessorCountEx(0xffff);

    if (!started || maximum <= started)
        return 7;
#endif
    for (uint32_t index = 0; index < maximum; ++index) {
        int32_t status;

        ids[index] = 0x5a5a5a5a;
        status = HalGetProcessorIdByNtNumber(index, &ids[index]);
#ifdef WHISKY_TEST_UNSTARTED_PROCESSORS
        if (index >= started) {
            if (status != (int32_t)0xc0000225 || ids[index] != 0x5a5a5a5a ||
                HalGetProcessorIdByNtNumber(index, (uint32_t *)(uintptr_t)1) !=
                    (int32_t)0xc0000225)
                return 8;
            continue;
        }
#endif
        if (status)
            return 3;
        for (uint32_t previous = 0; previous < index; ++previous)
            if (ids[previous] == ids[index])
                return 4;
    }
    KeIpiGenericCall(processor_callback, 0);
    if (ipi_errors || ipi_calls != KeQueryActiveProcessorCountEx(0xffff))
        return 5;
    __try {
        HalGetProcessorIdByNtNumber(0, (uint32_t *)(uintptr_t)1);
    } __except (access_filter(_exception_info())) {
    }
    return fault_count != 2 ? 6 : 0;
}

int32_t DriverEntry(void *driver, void *registry_path)
{
    uint16_t result = 0x5a5a;
    void *device = 0;
    void *pdo = 0;
    int error;

    (void)registry_path;
    *(void **)((unsigned char *)driver + 0x68) = (void *)unload_pointer;
    if (IoGetDeviceNumaNode(0, &result) != (int32_t)0xc000000d ||
        result != 0x5a5a ||
        IoGetDeviceNumaNode(0, (uint16_t *)(uintptr_t)1) != (int32_t)0xc000000d)
        return (int32_t)0xc0020c01;
    if (IoCreateDevice(driver, 0, 0, 0x2a, 0, 0, &device))
        return (int32_t)0xc0020c02;
    error = IoGetDeviceNumaNode(device, &result) != (int32_t)0xc000000d ||
            result != 0x5a5a;
    IoDeleteDevice(device);
    if (error)
        return (int32_t)0xc0020c03;
    if (IoReportDetectedDevice(driver, 0, 0, 9, 0, 0, 0, &pdo))
        return (int32_t)0xc0020c04;
    error = verify_pdo(pdo);
    IoDeleteDevice(pdo);
    if (error)
        return (int32_t)(0xc0020c10U + error);
    error = verify_processors();
    return error ? (int32_t)(0xc0020c20U + error) : 0;
}
