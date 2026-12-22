// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>
typedef int32_t NTSTATUS;

struct feature_configuration {
    uint32_t feature_id;
    uint32_t flags;
    uint32_t variant_payload;
};

__declspec(dllimport) NTSTATUS RtlQueryFeatureConfiguration(
    uint32_t, uint32_t, uint64_t *, struct feature_configuration *);
__declspec(dllimport) uint64_t RtlQueryFeatureConfigurationChangeStamp(void);
__declspec(dllimport) uint8_t KfRaiseIrql(uint8_t);
__declspec(dllimport) void KeLowerIrql(uint8_t);

static void unload(void *driver) { (void)driver; }
static void (*volatile relocation_anchor)(void *) = unload;

NTSTATUS DriverEntry(void *driver, void *registry)
{
    struct feature_configuration configuration;
    uint64_t stamp = 0;
    uint8_t previous_irql;
    (void)registry;

    *(void **)((uint8_t *)driver + 0x68) = (void *)relocation_anchor;

    if (RtlQueryFeatureConfiguration(0x02762403, 0, &stamp,
                                     &configuration) != 0 ||
        configuration.feature_id != 0x02762403 ||
        configuration.flags != 0x29 || configuration.variant_payload != 0 ||
        stamp != 1 || RtlQueryFeatureConfigurationChangeStamp() != stamp)
        return (NTSTATUS)0xc0020f01;

    configuration.feature_id = 0xaaaaaaaa;
    configuration.flags = 0xbbbbbbbb;
    configuration.variant_payload = 0xcccccccc;
    stamp = 0xddddddddddddddddULL;
    if (RtlQueryFeatureConfiguration(1, 2, &stamp, &configuration) !=
            (NTSTATUS)0xc000000d || configuration.feature_id != 0xaaaaaaaa ||
        configuration.flags != 0xbbbbbbbb ||
        configuration.variant_payload != 0xcccccccc ||
        stamp != 0xddddddddddddddddULL)
        return (NTSTATUS)0xc0020f02;

    if (RtlQueryFeatureConfiguration(0xfedcba98, 0, &stamp,
                                     &configuration) !=
            (NTSTATUS)0xc0000225 ||
        configuration.feature_id != 0xfedcba98 || configuration.flags != 0 ||
        configuration.variant_payload != 0 || stamp != 1)
        return (NTSTATUS)0xc0020f03;

    previous_irql = KfRaiseIrql(1);
    NTSTATUS apc_status = RtlQueryFeatureConfiguration(
        0x02762403, 1, &stamp, &configuration);
    KeLowerIrql(previous_irql);
    if (apc_status != 0 || configuration.feature_id != 0x02762403 ||
        configuration.flags != 0x29 || stamp != 1)
        return (NTSTATUS)0xc0020f04;

    return 0;
}
