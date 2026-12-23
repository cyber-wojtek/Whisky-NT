/* SPDX-License-Identifier: GPL-2.0 */
#ifndef WHISKY_NT_POWER_LAYOUTS_H
#define WHISKY_NT_POWER_LAYOUTS_H

/* Public WDK layouts, corroborated by the 19041.2965 registration code.
 * Internal field names use age-5 PDB candidates. Exact target accesses
 * corroborate the asserted offsets. Unused members carry no lifecycle claim. */
struct whisky_nt_po_fx_idle_state {
    u64 transition_latency;
    u64 residency_requirement;
    u32 nominal_power;
};

struct whisky_nt_po_fx_component_v1 {
    u8 id[16];
    u32 idle_state_count;
    u32 deepest_wakeable_idle_state;
    struct whisky_nt_po_fx_idle_state *idle_states;
};

struct whisky_nt_po_fx_component_v2 {
    u8 id[16];
    u64 flags;
    u32 deepest_wakeable_idle_state;
    u32 idle_state_count;
    struct whisky_nt_po_fx_idle_state *idle_states;
    u32 provider_count;
    u32 *providers;
};

struct whisky_nt_po_fx_device_v1 {
    u32 version;
    u32 component_count;
    void *component_active;
    void *component_idle;
    void *component_idle_state;
    void *device_power_required;
    void *device_power_not_required;
    void *power_control;
    void *device_context;
    struct whisky_nt_po_fx_component_v1 components[];
};

struct whisky_nt_po_fx_device_v2 {
    u32 version;
    u64 flags;
    void *component_active;
    void *component_idle;
    void *component_idle_state;
    void *device_power_required;
    void *device_power_not_required;
    void *power_control;
    void *device_context;
    u32 component_count;
    struct whisky_nt_po_fx_component_v2 components[];
};

struct whisky_nt_po_fx_device_v3 {
    u32 version;
    u64 flags;
    void *component_active;
    void *component_idle;
    void *component_idle_state;
    void *device_power_required;
    void *device_power_not_required;
    void *power_control;
    void *directed_power_up;
    void *directed_power_down;
    u32 directed_timeout;
    void *device_context;
    u32 component_count;
    struct whisky_nt_po_fx_component_v2 components[];
};

struct whisky_nt_pop_fx_callbacks {
    void *component_active;
    void *component_idle;
    void *component_idle_state;
    void *device_power_required;
    void *device_power_not_required;
    void *power_control;
    void *component_critical_transition;
    void *drips_watchdog;
    void *directed_power_up;
    void *directed_power_down;
};

struct whisky_nt_power_work_item_layout {
    struct whisky_nt_list_entry_layout list;
    void *routine;
    void *parameter;
};

struct whisky_nt_pop_fx_work_order {
    struct whisky_nt_power_work_item_layout work_item;
    s32 work_count;
    void *context;
    void *watchdog_timer_info;
};

struct whisky_nt_pop_fx_active_time_accounting {
    u64 total;
    u64 unattributed;
    u64 buckets[5];
    u64 per_bucket[5];
};

struct whisky_nt_pop_fx_accounting {
    u64 lock;
    u8 active;
    u32 drips_required_state;
    s32 level;
    s64 active_stamp;
    struct whisky_nt_pop_fx_active_time_accounting cs_active_time;
    struct whisky_nt_pop_fx_active_time_accounting cs_critical_active_time;
};

struct whisky_nt_power_kdpc_layout {
    union {
        u32 target_info;
        struct { u8 type, importance; u16 number; };
    };
    struct whisky_nt_single_list_entry_layout dpc_list_entry;
    u64 processor_history;
    void *deferred_routine;
    void *deferred_context;
    void *system_argument1;
    void *system_argument2;
    void *dpc_data;
};

struct whisky_nt_power_remove_lock_layout {
    u8 removed;
    u8 reserved[3];
    s32 io_count;
    struct whisky_nt_kevent_layout remove_event;
};

struct whisky_nt_pop_fx_watchdog_info {
    struct whisky_nt_list_entry_layout link;
    struct whisky_nt_ktimer_layout timer;
    struct whisky_nt_power_kdpc_layout dpc;
    struct whisky_nt_pop_fx_work_order *work_order;
    void *current_work_info;
    u64 watchdog_start;
    void *worker_thread;
};

struct whisky_nt_pop_fx_directed_transition {
    void *completion_context;
    s32 completion_status;
    union {
        u32 flags;
        struct { u32 irp_pending : 1; u32 irp_completed : 1; u32 reserved : 30; };
    };
};

struct whisky_nt_pop_fx_component;
struct whisky_nt_pop_fx_device {
    struct whisky_nt_list_entry_layout link;
    void *irp;
    void *irp_data;
    u32 status;
    s32 power_required_call;
    s32 power_not_required_call;
    struct whisky_nt_device_node_layout *device_node;
    void *dpm_context;
    void *plugin;
    void *plugin_handle;
    void *acpi_plugin;
    void *acpi_plugin_handle;
    struct whisky_nt_device_object_layout *device_object;
    struct whisky_nt_device_object_layout *target_device;
    struct whisky_nt_pop_fx_callbacks callbacks;
    void *driver_context;
    struct whisky_nt_list_entry_layout acpi_link;
    struct whisky_nt_kernel_unicode_string device_id;
    s32 common_reference_flags;
    struct whisky_nt_power_remove_lock_layout remove_lock;
    struct whisky_nt_power_remove_lock_layout acpi_remove_lock;
    struct whisky_nt_pop_fx_work_order work_order;
    u64 idle_lock;
    struct whisky_nt_ktimer_layout idle_timer;
    struct whisky_nt_power_kdpc_layout idle_dpc;
    u64 idle_timeout;
    u64 idle_stamp;
    void *next_irp_device_object[2];
    u32 next_irp_power_state[2];
    void *next_irp_caller_completion[2];
    void *next_irp_caller_context[2];
    struct whisky_nt_kevent_layout irp_complete_event;
    void *power_on_dump_device_callback;
    struct whisky_nt_pop_fx_accounting accounting;
    u32 flags;
    u32 component_count;
    struct whisky_nt_pop_fx_component **components;
    u32 log_entries;
    void *log;
    s32 log_index;
    void *drips_watchdog_driver_object;
    struct {
        struct whisky_nt_list_entry_layout link;
        u32 component_index;
        void **child_devices;
        u32 child_device_count;
    } drips_watchdog_context;
    u32 directed_timeout;
    struct whisky_nt_pop_fx_work_order directed_work_order;
    struct whisky_nt_pop_fx_watchdog_info directed_work_watchdog_info;
    u64 directed_lock;
    s32 directed_transition_call_count;
    struct whisky_nt_pop_fx_directed_transition directed_transition_state;
    void *power_profile;
    struct whisky_nt_kernel_unicode_string friendly_name;
};

/* _POP_IRP_DATA, corroborated by the 19041.2965 allocation, dispatch,
 * completion and wake access paths. PowerState is a 32-bit union. */
struct whisky_nt_pop_irp_data {
    struct whisky_nt_list_entry_layout link;
    void *irp;
    struct whisky_nt_device_object_layout *pdo;
    struct whisky_nt_device_object_layout *target_device;
    struct whisky_nt_device_object_layout *current_device;
    u64 watchdog_start;
    struct whisky_nt_ktimer_layout watchdog_timer;
    struct whisky_nt_power_kdpc_layout watchdog_dpc;
    u8 minor_function;
    u32 power_state_type;
    u32 power_state;
    u8 watchdog_enabled;
    struct whisky_nt_pop_fx_device *fx_device;
    u8 system_transition;
    u8 notify_pep;
    s32 irp_sequence_id;
    union {
        struct {
            void *caller_completion;
            void *caller_context;
            struct whisky_nt_device_object_layout *caller_device;
            u8 system_wake;
        } device;
        struct {
            struct whisky_nt_po_device_notify_layout *notify_device;
            u8 fx_device_activated;
        } system;
    };
    u32 dstate_reason;
};

static_assert(sizeof(struct whisky_nt_pop_irp_data) == 0x100);
static_assert(offsetof(struct whisky_nt_pop_irp_data, watchdog_timer) == 0x38);
static_assert(offsetof(struct whisky_nt_pop_irp_data, watchdog_dpc) == 0x78);
static_assert(offsetof(struct whisky_nt_pop_irp_data, minor_function) == 0xb8);
static_assert(offsetof(struct whisky_nt_pop_irp_data, power_state_type) == 0xbc);
static_assert(offsetof(struct whisky_nt_pop_irp_data, power_state) == 0xc0);
static_assert(offsetof(struct whisky_nt_pop_irp_data, fx_device) == 0xc8);
static_assert(offsetof(struct whisky_nt_pop_irp_data, device) == 0xd8);
static_assert(offsetof(struct whisky_nt_pop_irp_data, device.system_wake) == 0xf0);
static_assert(offsetof(struct whisky_nt_pop_irp_data, dstate_reason) == 0xf8);

struct whisky_nt_pop_fx_provider { u32 index; u8 activating; };
struct whisky_nt_pop_fx_dependent { u32 index; u32 provider_index; };
struct whisky_nt_pop_fx_component {
    u8 id[16];
    u32 index;
    struct whisky_nt_pop_fx_work_order work_order;
    struct whisky_nt_pop_fx_device *device;
    union {
        u64 flags;
        struct { u32 reference_count : 30; u32 idling : 1; u32 active : 1;
                 u32 critical_idle_override : 1; u32 resident_override : 1;
                 u32 reserved : 30; };
    };
    s32 resident;
    struct whisky_nt_kevent_layout active_event;
    u64 idle_lock;
    s32 idle_condition_complete;
    s32 idle_state_complete;
    u64 idle_stamp;
    u32 current_idle_state;
    u32 idle_state_count;
    struct whisky_nt_po_fx_idle_state *idle_states;
    u32 deepest_wakeable_idle_state;
    u32 provider_count;
    struct whisky_nt_pop_fx_provider *providers;
    u32 idle_provider_count;
    u32 dependent_count;
    struct whisky_nt_pop_fx_dependent *dependents;
    struct whisky_nt_pop_fx_accounting accounting;
    void *performance;
    void *power_profile;
};

static_assert(sizeof(struct whisky_nt_po_fx_idle_state) == 0x18);
static_assert(sizeof(struct whisky_nt_po_fx_component_v1) == 0x20);
static_assert(sizeof(struct whisky_nt_po_fx_component_v2) == 0x38);
static_assert(offsetof(struct whisky_nt_po_fx_device_v1, components) == 0x40);
static_assert(offsetof(struct whisky_nt_po_fx_device_v2, components) == 0x50);
static_assert(offsetof(struct whisky_nt_po_fx_device_v3, components) == 0x68);
static_assert(sizeof(struct whisky_nt_pop_fx_work_order) == 0x38);
static_assert(sizeof(struct whisky_nt_pop_fx_accounting) == 0xe0);
static_assert(sizeof(struct whisky_nt_power_kdpc_layout) == 0x40);
static_assert(sizeof(struct whisky_nt_pop_fx_device) == 0x4b8);
static_assert(offsetof(struct whisky_nt_pop_fx_device, device_node) == 0x30);
static_assert(offsetof(struct whisky_nt_pop_fx_device, callbacks) == 0x70);
static_assert(offsetof(struct whisky_nt_pop_fx_device, driver_context) == 0xc0);
static_assert(offsetof(struct whisky_nt_pop_fx_device, acpi_remove_lock) == 0x110);
static_assert(offsetof(struct whisky_nt_pop_fx_device, flags) == 0x338);
static_assert(offsetof(struct whisky_nt_pop_fx_device, components) == 0x340);
static_assert(sizeof(struct whisky_nt_pop_fx_component) == 0x1b8);
static_assert(offsetof(struct whisky_nt_pop_fx_component, flags) == 0x58);
static_assert(offsetof(struct whisky_nt_pop_fx_component, idle_condition_complete) == 0x88);
static_assert(offsetof(struct whisky_nt_pop_fx_component, current_idle_state) == 0x98);
static_assert(offsetof(struct whisky_nt_pop_fx_component, providers) == 0xb0);
#endif
