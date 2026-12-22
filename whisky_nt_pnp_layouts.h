/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_PNP_LAYOUTS_H
#define WHISKY_NT_PNP_LAYOUTS_H

struct whisky_nt_device_capabilities_layout {
    u16 size;
    u16 version;
    u32 flags;
    u32 address;
    u32 ui_number;
    u32 device_state[7];
    u32 system_wake;
    u32 device_wake;
    u32 d1_latency;
    u32 d2_latency;
    u32 d3_latency;
};

struct whisky_nt_pnp_bus_information_layout {
    guid_t bus_type;
    u32 legacy_bus_type;
    u32 bus_number;
};

static_assert(sizeof(struct whisky_nt_device_capabilities_layout) == 0x40);
static_assert(sizeof(struct whisky_nt_pnp_bus_information_layout) == 0x18);

#endif
