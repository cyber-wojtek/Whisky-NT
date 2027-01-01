// SPDX-License-Identifier: GPL-2.0
#ifndef WHISKY_NT_CONFIGURATION_H
#define WHISKY_NT_CONFIGURATION_H

/* AMD64 CONFIGURATION_INFORMATION. The reference PAGEDATA image at
 * RVA 0xd2d828 has only Version initialized. Classpnp and disk modify
 * DiskCount directly. IoCreateDevice and boot volume selection do not. */
struct whisky_nt_configuration_information {
    u32 disk_count;
    u32 floppy_count;
    u32 cdrom_count;
    u32 tape_count;
    u32 scsi_port_count;
    u32 serial_count;
    u32 parallel_count;
    u8 at_disk_primary_address_claimed;
    u8 at_disk_secondary_address_claimed;
    u8 padding[2];
    u32 version;
    u32 medium_changer_count;
};

static_assert(sizeof(struct whisky_nt_configuration_information) == 0x28, "configuration size");
static_assert(offsetof(struct whisky_nt_configuration_information, disk_count) == 0, "disk count");
static_assert(offsetof(struct whisky_nt_configuration_information, at_disk_primary_address_claimed) == 0x1c, "primary claim");
static_assert(offsetof(struct whisky_nt_configuration_information, at_disk_secondary_address_claimed) == 0x1d, "secondary claim");
static_assert(offsetof(struct whisky_nt_configuration_information, version) == 0x20, "version");
static_assert(offsetof(struct whisky_nt_configuration_information, medium_changer_count) == 0x24, "changer count");

/* One writable instance in the loaded Executive's data segment. A fresh
 * module load restores the initializer. Neither PE unload nor a new
 * registration may reset the counters or invalidate a retained pointer. */
static struct whisky_nt_configuration_information whisky_nt_configuration
    __attribute__((aligned(8))) = {
        .version = sizeof(struct whisky_nt_configuration_information),
    };

static struct whisky_nt_configuration_information *WHISKY_NT_MS_ABI
whisky_nt_IoGetConfigurationInformation(void)
{
    return &whisky_nt_configuration;
}
#endif
