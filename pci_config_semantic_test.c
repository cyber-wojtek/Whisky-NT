// SPDX-License-Identifier: GPL-2.0
#include <stdint.h>

typedef uint8_t UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef void (*PDRIVER_UNLOAD)(void *driver_object);

struct DRIVER_OBJECT_PREFIX {
    uint8_t reserved[0x68];
    PDRIVER_UNLOAD driver_unload;
};

extern ULONG HalGetBusDataByOffset(ULONG bus_data_type, ULONG bus_number,
                                   ULONG slot_number, void *buffer,
                                   ULONG offset, ULONG length);
extern ULONG HalSetBusDataByOffset(ULONG bus_data_type, ULONG bus_number,
                                   ULONG slot_number, const void *buffer,
                                   ULONG offset, ULONG length);

#define STATUS_SUCCESS 0
#define STATUS_UNSUCCESSFUL ((NTSTATUS)0xc0000001)
#define PCI_CONFIGURATION 4
#define I801_BUS 0
#define I801_SLOT 0x7f
#define I801_VENDOR_ID 0x8086
#define I801_DEVICE_ID 0x2930
#define BOCHS_SLOT 0x01
#define PCI_TEST_FAILURE(step) ((NTSTATUS)(0xc0000100u + (step)))

static NTSTATUS check_config(void)
{
    UCHAR config[66];
    UCHAR original_interrupt_line;
    UCHAR attempted_interrupt_line;
    UCHAR unowned_probe = 0x5a;
    ULONG transferred;

    transferred = HalGetBusDataByOffset(PCI_CONFIGURATION, I801_BUS,
                                        I801_SLOT, config, 0, 4);
    if (transferred != 4 || config[0] != 0x86 || config[1] != 0x80 ||
        config[2] != 0x30 || config[3] != 0x29)
        return PCI_TEST_FAILURE(1);

    transferred = HalGetBusDataByOffset(PCI_CONFIGURATION, I801_BUS,
                                        I801_SLOT, config, 0x3f, 2);
    if (transferred != 2)
        return PCI_TEST_FAILURE(2);

    transferred = HalGetBusDataByOffset(PCI_CONFIGURATION, I801_BUS,
                                        I801_SLOT, &original_interrupt_line,
                                        0x3c, 1);
    if (transferred != 1)
        return PCI_TEST_FAILURE(3);
    attempted_interrupt_line = original_interrupt_line ^ 1;
    if (HalSetBusDataByOffset(PCI_CONFIGURATION, I801_BUS, I801_SLOT,
                              &attempted_interrupt_line, 0x3c, 1) != 0)
        return PCI_TEST_FAILURE(4);
    if (HalGetBusDataByOffset(PCI_CONFIGURATION, I801_BUS, I801_SLOT,
                              config, 0x3c, 1) != 1 ||
        config[0] != original_interrupt_line)
        return PCI_TEST_FAILURE(5);

    if (HalGetBusDataByOffset(PCI_CONFIGURATION, I801_BUS, I801_SLOT,
                              config, 4096, 1) != 0 ||
        HalSetBusDataByOffset(PCI_CONFIGURATION, I801_BUS, I801_SLOT,
                              &attempted_interrupt_line, 4096, 1) != 0)
        return PCI_TEST_FAILURE(7);

    if (HalSetBusDataByOffset(PCI_CONFIGURATION, I801_BUS, BOCHS_SLOT,
                              &unowned_probe, 0x3c, 1) != 0)
        return PCI_TEST_FAILURE(8);

    return STATUS_SUCCESS;
}

void DriverUnload(void *driver_object)
{
    (void)driver_object;
}

static PDRIVER_UNLOAD volatile unload_reference = DriverUnload;

NTSTATUS DriverEntry(void *driver_object, void *registry_path)
{
    (void)registry_path;
    ((struct DRIVER_OBJECT_PREFIX *)driver_object)->driver_unload =
        unload_reference;
    return check_config();
}
