#ifndef WHISKY_NTMM_H
#define WHISKY_NTMM_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define WHISKY_NTMM_IOCTL_MAGIC 0xd7
#define WHISKY_NTMM_ABI_VERSION 3u
#define WHISKY_NTMM_GATEWAY_PGOFF 4u
#define WHISKY_NTMM_KUSER_PGOFF 8u
#define WHISKY_NTMM_GATEWAY_SIGNAL_RESTORER_OFFSET 32u

struct whisky_ntmm_registration {
    __u32 version;
    __u32 flags;
    __u64 selector;
    __u64 gateway_start;
    __u64 gateway_end;
    __u64 task_pid;
};

struct whisky_ntmm_info {
    __u64 kernel_pgd;
    __u64 user_pgd;
    __u64 shared_page_pfn;
    __u32 pti_enabled;
    __u32 mapping_count;
    __u32 callback_count;
    __u32 upper_mapping_count;
    __u64 upper_address;
    __u64 upper_pgd;
    __u64 upper_p4d;
    __u64 upper_pud;
    __u64 upper_pmd;
    __u64 upper_pte;
    __u64 upper_pte_value;
    __u32 upper_protection;
    __u32 upper_mapped;
    __u32 l5_enabled;
    __u32 upper_reserved;
    __u64 upper_pgd_value;
    __u64 upper_p4d_value;
    __u64 upper_pud_value;
    __u64 upper_pmd_value;
    __u64 kernel_upper_pgd_value;
    __u64 kernel_upper_pgd_original_value;
    __u32 shared_page_count;
    __u32 upper_page_count;
};

struct whisky_ntmm_touch {
    __u8 value;
    __u8 write;
    __u16 reserved;
    __u8 observed;
    __u8 padding[3];
};

struct whisky_ntmm_mirror {
    __u64 source_address;
    __u64 size;
    __u32 protection;
    __u32 reserved;
    __u64 upper_address;
};

struct whisky_ntmm_xstate_test {
    __u32 iterations;
    __u32 migrations;
    __u32 mismatches;
    __u32 reserved;
};

/* A PE image is copied into kernel-owned pages and relocated before it is
 * exposed through this interface.  Images with unresolved imports remain
 * non-executable and must not be called as a driver. */
struct whisky_ntmm_pe_load {
    __u64 image;
    __u64 size;
    __u32 flags;
    __u32 reserved;
    __u64 image_id;
    __u64 entry_rva;
    __u64 image_base;
    __u64 mapped_size;
    __u32 import_count;
    __u32 unresolved_imports;
    __u32 resolved_imports;
    __u32 executable;
    __u32 machine;
    __u32 security_cookie_initialized;
    __u32 guard_cf_count;
    __u64 guard_cf_table_rva;
    __u32 guard_cf_table_validated;
    __u32 guard_cf_targets_installed;
    __u32 ibt_landing_count;
    /* Optional case-insensitive provider name, for example ntoskrnl.exe. */
    __u64 module_name;
    __u32 module_name_length;
    __u32 export_provider;
    __u32 export_count;
    __u32 reserved3;
    /* Optional Windows loader path for SystemModuleInformation queries. */
    __u64 image_path;
    __u32 image_path_length;
    __u32 reserved4;
};

struct whisky_ntmm_driver_start {
    __u64 image_id;
    __u64 driver_name;
    __u64 registry_path;
    __u64 driver_object;
    __u32 entry_status;
    __u32 flags;
};

#define WHISKY_NTMM_DRIVER_START_SYSTEM 0x01u

struct whisky_ntmm_unicode_string {
    __u16 length;
    __u16 maximum_length;
    __u32 padding;
    __u64 buffer;
};

struct whisky_ntmm_driver_stop {
    __u64 driver_object;
    __u32 unload_called;
    __u32 reserved;
};

/* Registry values are staged into the executive before native image entry.
 * Paths and names are UTF-16 buffers owned by the caller for the ioctl. */
struct whisky_ntmm_registry_value {
    __u64 key_path;
    __u32 key_path_length;
    __u32 reserved0;
    __u64 value_name;
    __u32 value_name_length;
    __u32 type;
    __u64 data;
    __u32 data_length;
    __u32 reserved1;
};

struct whisky_ntmm_registry_key_metadata {
    __u64 key_path;
    __u32 key_path_length;
    __u32 reserved;
    __u64 last_write_time_100ns;
};

/* One captured WHRG or WHR2 transaction. The caller owns the bytes
 * until this synchronous ioctl returns. */
struct whisky_ntmm_registry_snapshot {
    __u64 bytes;
    __u64 length;
};

struct whisky_ntmm_boot_volume {
    __u32 version;
    __u32 initialization_phase;
    __u32 linux_device_major;
    __u32 linux_device_minor;
    __u32 windows_disk_number;
    __u32 windows_partition_number;
    __u32 disk_signature;
    __u32 partition_signature;
};

struct whisky_ntmm_boot_phase {
    __u32 version;
    __u32 phase;
    __u32 status;
    __u32 reserved;
};

struct whisky_ntmm_firmware_range {
    __u64 address;
    __u64 length;
    __u32 type;
    __u32 reserved;
};

struct whisky_ntmm_pnp_bind_firmware {
    __u64 driver_object;
    __u64 firmware_ranges;
    __u32 firmware_range_count;
    __u32 status;
    __u32 flags;
    __u32 start_status;
    __u32 reserved;
};

#define WHISKY_NTMM_PNP_START_FIRMWARE 0x01u
#define WHISKY_NTMM_FIRMWARE_MAX_RANGES 4096u

struct whisky_ntmm_em_database {
    __u64 data;
    __u32 length;
    __u32 format_version;
};

struct whisky_ntmm_pci_device {
    __u32 segment;
    __u32 bus;
    __u32 slot;
    __u32 reserved;
};

struct whisky_ntmm_pci_claim {
    __u32 segment;
    __u32 bus;
    __u32 slot;
    __u32 flags;
};

#define WHISKY_NTMM_PE_ALLOW_UNRESOLVED 0x00000001u
#define WHISKY_NTMM_PE_KERNEL_IMAGE     0x00000002u
#define WHISKY_NTMM_PE_USER_IMAGE       0x00000004u
#define WHISKY_NTMM_PE_EXECUTABLE       0x00000008u
#define WHISKY_NTMM_PE_EXPORT_PROVIDER  0x00000010u

/* Protection values use the NT-style read/write/execute bit positions. */
#define WHISKY_NTMM_PROT_READ  0x1u
#define WHISKY_NTMM_PROT_WRITE 0x2u
#define WHISKY_NTMM_PROT_EXEC  0x4u

#define WHISKY_NTMM_QUERY _IOR(WHISKY_NTMM_IOCTL_MAGIC, 0x00, struct whisky_ntmm_info)
#define WHISKY_NTMM_FLUSH _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x01)
#define WHISKY_NTMM_UPPER_MAP _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x02)
#define WHISKY_NTMM_UPPER_PROTECT _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x03, __u32)
#define WHISKY_NTMM_UPPER_TOUCH _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x04, struct whisky_ntmm_touch)
#define WHISKY_NTMM_UPPER_UNMAP _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x05)
#define WHISKY_NTMM_UPPER_MIRROR _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x06, struct whisky_ntmm_mirror)
#define WHISKY_NTMM_REGISTER _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x07, struct whisky_ntmm_registration)
#define WHISKY_NTMM_UNREGISTER _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x08)
#define WHISKY_NTMM_PE_LOAD _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x09, struct whisky_ntmm_pe_load)
#define WHISKY_NTMM_PE_UNLOAD _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x0a, __u64)
#define WHISKY_NTMM_XSTATE_HANDOFF _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x0b, struct whisky_ntmm_xstate_test)
#define WHISKY_NTMM_DRIVER_START _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x0c, struct whisky_ntmm_driver_start)
#define WHISKY_NTMM_DRIVER_STOP _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x0d, struct whisky_ntmm_driver_stop)
#define WHISKY_NTMM_REGISTRY_SNAPSHOT _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x21, struct whisky_ntmm_registry_snapshot)
#define WHISKY_NTMM_REGISTRY_SET _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x0e, struct whisky_ntmm_registry_value)
#define WHISKY_NTMM_REGISTRY_KEY_METADATA _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x1e, struct whisky_ntmm_registry_key_metadata)
#define WHISKY_NTMM_BOOT_VOLUME _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x0f, struct whisky_ntmm_boot_volume)
#define WHISKY_NTMM_BOOT_DRIVERS_COMPLETE _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x10)
#define WHISKY_NTMM_BOOT_PHASE _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x11, struct whisky_ntmm_boot_phase)
#define WHISKY_NTMM_EM_DATABASE _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x12, struct whisky_ntmm_em_database)
/* Wait through a complete action-worker pass with no new invalidations. */
#define WHISKY_NTMM_PNP_DRAIN _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x20)
#define WHISKY_NTMM_PNP_BIND_FIRMWARE _IOWR(WHISKY_NTMM_IOCTL_MAGIC, 0x13, struct whisky_ntmm_pnp_bind_firmware)
#define WHISKY_NTMM_PCI_CLAIM _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x14, struct whisky_ntmm_pci_device)
#define WHISKY_NTMM_PCI_RELEASE _IOW(WHISKY_NTMM_IOCTL_MAGIC, 0x15, struct whisky_ntmm_pci_device)
/* The immediate ioctl argument selects the I/O shutdown phase. Complete
 * filesystem shutdown between the ordinary and last-chance calls. */
#define WHISKY_NTMM_SHUTDOWN_IO _IO(WHISKY_NTMM_IOCTL_MAGIC, 0x1f)
#define WHISKY_NTMM_SHUTDOWN_ORDINARY 0u
#define WHISKY_NTMM_SHUTDOWN_LAST_CHANCE 1u

#define WHISKY_NTMM_EM_WIRE_MAGIC 0x314d4557u /* WEM1 */
#define WHISKY_NTMM_EM_WIRE_VERSION 1u

#endif
