/* SPDX-License-Identifier: GPL-2.0 */
#include <stddef.h>
#include <stdint.h>

struct cpuid_result {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
};

struct exception_record {
    uint32_t code;
    uint32_t flags;
    struct exception_record *nested;
    void *address;
    uint32_t parameter_count;
    uint32_t reserved;
    uintptr_t information[15];
};

struct exception_pointers {
    struct exception_record *record;
    void *context;
};

__declspec(dllimport) uint8_t HviIsAnyHypervisorPresent(void);
__declspec(dllimport) uint8_t HviIsHypervisorMicrosoftCompatible(void);
__declspec(dllimport) void HviGetHypervisorInterface(struct cpuid_result *);
__declspec(dllimport) void HviGetHypervisorFeatures(struct cpuid_result *);
__declspec(dllimport) void KeFlushWriteBuffer(void);

static void unload(void *driver)
{
    (void)driver;
}

static void (*volatile unload_pointer)(void *) = unload;
static volatile unsigned fault_calls;
static volatile uintptr_t expected_fault_address;

static struct cpuid_result cpuid(uint32_t leaf)
{
    struct cpuid_result result;

    __asm__ volatile("cpuid"
                     : "=a"(result.eax), "=b"(result.ebx),
                       "=c"(result.ecx), "=d"(result.edx)
                     : "a"(leaf), "c"(0));
    return result;
}

static int access_filter(struct exception_pointers *pointers)
{
    const struct exception_record *record = pointers->record;

    if (record->code != 0xc0000005U || record->flags ||
        record->parameter_count != 2 || record->information[0] != 1 ||
        record->information[1] != expected_fault_address || !record->address)
        return 0;
    ++fault_calls;
    return 1;
}

static int query_result(void (*query)(struct cpuid_result *),
                        const struct cpuid_result *expected)
{
    uint8_t storage[sizeof(*expected) + 2];
    unsigned before = fault_calls;

    for (unsigned index = 0; index < sizeof(storage); ++index)
        storage[index] = 0xa5;
    query((struct cpuid_result *)(storage + 1));
    if (storage[0] != 0xa5 || storage[sizeof(storage) - 1] != 0xa5)
        return 1;
    for (unsigned index = 0; index < sizeof(*expected); ++index)
        if (storage[index + 1] != ((const uint8_t *)expected)[index])
            return 2;
    for (unsigned address = 0; address < 2; ++address) {
        expected_fault_address = address;
        __try {
            query((struct cpuid_result *)(uintptr_t)address);
        } __except(access_filter(_exception_info())) {
        }
    }
    return fault_calls == before + 2 ? 0 : 3;
}

int32_t DriverEntry(void *driver, void *registry)
{
    struct cpuid_result processor = cpuid(1);
    struct cpuid_result interface = {0};
    struct cpuid_result features = {0};
    uint8_t present = 0;
    uint8_t compatible;
    int result;

    (void)registry;
    if (processor.ecx & (1U << 31)) {
        interface = cpuid(0x40000001);
        present = interface.eax != 0x766e6258U;
    }
    if (!present)
        interface = (struct cpuid_result){0};
    compatible = interface.eax == 0x31237648U;
    if (compatible)
        features = cpuid(0x40000003);
    if (HviIsAnyHypervisorPresent() != present)
        return (int32_t)0xe0010e01U;
    if (HviIsHypervisorMicrosoftCompatible() != compatible)
        return (int32_t)0xe0010e02U;
    result = query_result(HviGetHypervisorInterface, &interface);
    if (result)
        return (int32_t)(0xe0010e10U + result);
    result = query_result(HviGetHypervisorFeatures, &features);
    if (result)
        return (int32_t)(0xe0010e20U + result);
    KeFlushWriteBuffer();
    *(void (**)(void *))((uint8_t *)driver + 0x68) = unload_pointer;
    return 0;
}
