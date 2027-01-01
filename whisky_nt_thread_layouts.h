// SPDX-License-Identifier: GPL-2.0
#ifndef WHISKY_NT_THREAD_LAYOUTS_H
#define WHISKY_NT_THREAD_LAYOUTS_H

#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include "whisky_nt_working_set.h"

/* Windows AMD64 type layouts under validation. The 19045.2965 kernel
 * PDB matches by GUID and DBI age. Check individual fields against the
 * target before relying on them. */

struct whisky_nt_context_layout;
struct whisky_seh_context;
struct whisky_nt_import_caller;
struct whisky_nt_device_object_layout;
struct whisky_nt_ejob_layout;
struct whisky_nt_kdpc_layout;
struct whisky_nt_kprcb_layout;
struct whisky_nt_kprocess_layout;
struct whisky_nt_kqueue_layout;
struct whisky_nt_kscb_layout;
struct whisky_nt_kscheduling_group_layout;
struct whisky_nt_kthread_counters_layout;
struct whisky_nt_ktrap_frame_layout;
struct whisky_nt_kums_context_header_layout;
struct whisky_nt_termination_port_layout;
struct whisky_nt_thread_energy_values_layout;
struct whisky_nt_ums_control_block_layout;
struct whisky_nt_unicode_string_layout;
struct whisky_nt_xsave_format_layout;
struct whisky_nt_xstate_save_layout;

struct whisky_nt_list_entry_layout {
    struct whisky_nt_list_entry_layout *flink;
    struct whisky_nt_list_entry_layout *blink;
};

struct whisky_nt_dispatcher_header_layout {
    union {
        s32 lock;
        s32 lock_nv;
        struct {
            u8 type;
            u8 signalling;
            u8 size;
            u8 reserved1;
        } __packed;
        struct {
            u8 timer_type;
            u8 timer_control_flags;
            u8 hand;
            u8 timer_misc_flags;
        } __packed;
        struct {
            u8 timer2_type;
            u8 timer2_flags;
            u8 timer2_component_id;
            u8 timer2_relative_id;
        } __packed;
        struct {
            u8 queue_type;
            u8 queue_control_flags;
            u8 queue_size;
            u8 queue_reserved;
        } __packed;
        struct {
            u8 thread_type;
            u8 thread_reserved;
            u8 thread_control_flags;
            u8 debug_active;
        } __packed;
        struct {
            u8 mutant_type;
            u8 mutant_size;
            u8 dpc_active;
            u8 mutant_reserved;
        } __packed;
        struct {
            u8 timer2_inserted_padding[1];
            u8 absolute : 1;
            u8 wake : 1;
            u8 encoded_tolerable_delay : 6;
            u8 cycle_profiling : 1;
            u8 counter_profiling : 1;
            u8 group_scheduling : 1;
            u8 affinity_set : 1;
            u8 tagged : 1;
            u8 energy_profiling : 1;
            u8 scheduler_assist : 1;
            u8 thread_reserved_control_flags : 1;
            u8 index : 6;
            u8 inserted : 1;
            u8 expired : 1;
        } __packed;
        struct {
            u8 timer2_state_padding[1];
            u8 timer2_inserted : 1;
            u8 timer2_expiring : 1;
            u8 queue_reserved_control_flags : 6;
            u8 padding_2[1];
            u8 active_dr7 : 1;
            u8 instrumented : 1;
            u8 minimal : 1;
            u8 reserved4 : 2;
            u8 alt_syscall : 1;
            u8 ums_scheduled : 1;
            u8 ums_primary : 1;
        } __packed;
        struct {
            u8 padding_0[1];
            u8 abandoned : 1;
            u8 disable_increment : 1;
            u8 timer2_cancel_pending : 1;
            u8 timer2_set_pending : 1;
            u8 timer2_running : 1;
            u8 timer2_disabled : 1;
            u8 timer2_reserved_flags : 2;
        } __packed;
    };
    s32 signal_state;
    struct whisky_nt_list_entry_layout wait_list_head;
};

struct whisky_nt_guarded_mutex_layout {
    s32 count;
    u32 reserved_04;
    struct whisky_nt_kthread_layout *owner;
    u32 contention;
    u32 reserved_14;
    struct whisky_nt_dispatcher_header_layout gate_header;
    u32 old_irql;
    u32 reserved_34;
};

union whisky_nt_kwait_status_register_layout {
    u8 flags;
    struct {
        u8 state : 3;
        u8 affinity : 1;
        u8 priority : 1;
        u8 apc : 1;
        u8 user_apc : 1;
        u8 alert : 1;
    } __packed;
};

struct whisky_nt_kapc_state_layout {
    struct whisky_nt_list_entry_layout apc_list_head[2];
    struct whisky_nt_kprocess_layout *process;
    union {
        u8 in_progress_flags;
        struct {
            u8 kernel_apc_in_progress : 1;
            u8 special_apc_in_progress : 1;
        } __packed;
    };
    u8 kernel_apc_pending;
    union {
        u8 user_apc_pending_all;
        struct {
            u8 special_user_apc_pending : 1;
            u8 user_apc_pending : 1;
        } __packed;
    };
    u8 padding_2b[5];
};

struct whisky_nt_single_list_entry_layout {
    struct whisky_nt_single_list_entry_layout *next;
};

struct whisky_nt_kaffinity_ex_layout {
    u16 count;
    u16 size;
    u32 reserved;
    u64 bitmap[20];
};

struct whisky_nt_kprocess_layout {
    struct whisky_nt_dispatcher_header_layout header;
    struct whisky_nt_list_entry_layout profile_list_head;
    u64 directory_table_base;
    struct whisky_nt_list_entry_layout thread_list_head;
    u32 process_lock;
    u32 process_timer_delay;
    u64 deep_freeze_start_time;
    struct whisky_nt_kaffinity_ex_layout affinity;
    u64 affinity_padding[12];
    struct whisky_nt_list_entry_layout ready_list_head;
    struct whisky_nt_single_list_entry_layout swap_list_entry;
    struct whisky_nt_kaffinity_ex_layout active_processors;
    u64 active_processors_padding[12];
    u32 process_flags;
    u32 active_groups_mask;
    s8 base_priority;
    s8 quantum_reset;
    s8 visited;
    u8 execute_options;
    u16 thread_seed[20];
    u16 thread_seed_padding[12];
    u16 ideal_processor[20];
    u16 ideal_processor_padding[12];
    u16 ideal_node[20];
    u16 ideal_node_padding[12];
    u16 ideal_global_node;
    u16 spare1;
    u64 stack_count;
    struct whisky_nt_list_entry_layout process_list_entry;
    u64 cycle_time;
    u64 context_switches;
    void *scheduling_group;
    u32 freeze_count;
    u32 kernel_time;
    u32 user_time;
    u32 ready_time;
    u64 user_directory_table_base;
    u8 address_policy;
    u8 spare2[71];
    void *instrumentation_callback;
    u64 secure_state;
    u64 kernel_wait_time;
    u64 user_wait_time;
    u64 end_padding[8];
};

struct whisky_nt_eprocess_layout {
    struct whisky_nt_kprocess_layout pcb;
    u64 process_lock;
    void *unique_process_id;
    struct whisky_nt_list_entry_layout active_process_links;
    u64 rundown_protect;
    u32 flags2;
    u32 flags;
    u64 create_time;
    u64 process_quota_usage[2];
    u64 process_quota_peak[2];
    u64 peak_virtual_size;
    u64 virtual_size;
    struct whisky_nt_list_entry_layout session_process_links;
    u64 exception_port;
    u64 token;
    u64 mm_reserved;
    u64 address_creation_lock;
    u64 page_table_commitment_lock;
    void *rotate_in_progress;
    void *fork_in_progress;
    void *commit_charge_job;
    void *clone_root;
    u64 number_of_private_pages;
    u64 number_of_locked_pages;
    void *win32_process;
    void *job;
    void *section_object;
    void *section_base_address;
    u32 cookie;
    u32 cookie_padding;
    void *working_set_watch;
    void *win32_window_station;
    void *inherited_from_unique_process_id;
    u64 owner_process_id;
    void *peb;
    void *session;
    void *spare1;
    void *quota_block;
    void *object_table;
    void *debug_port;
    void *wow64_process;
    void *device_map;
    void *etw_data_source;
    u64 page_directory_pte;
    void *image_file_pointer;
    u8 image_file_name[15];
    u8 priority_class;
    void *security_port;
    void *se_audit_process_creation_info;
    struct whisky_nt_list_entry_layout job_links;
    void *highest_user_address;
    struct whisky_nt_list_entry_layout thread_list_head;
    s32 active_threads;
    u32 image_path_hash;
    u32 default_hard_error_processing;
    s32 last_thread_exit_status;
    u64 prefetch_trace;
    void *locked_pages_list;
    u64 read_operation_count;
    u64 write_operation_count;
    u64 other_operation_count;
    u64 read_transfer_count;
    u64 write_transfer_count;
    u64 other_transfer_count;
    u64 commit_charge_limit;
    u64 commit_charge;
    u64 commit_charge_peak;
    u8 vm_support_padding[0x28];
    struct whisky_nt_mmsupport_full_layout vm_support;
    struct whisky_nt_list_entry_layout mm_process_links;
    u32 modified_page_count;
    s32 exit_status;
    void *vad_root;
    void *vad_hint;
    u64 vad_count;
    u64 vad_physical_pages;
    u64 vad_physical_pages_limit;
    u8 alpc_context[0x20];
    struct whisky_nt_list_entry_layout timer_resolution_link;
    void *timer_resolution_stack_record;
    u32 requested_timer_resolution;
    u32 smallest_timer_resolution;
    u64 exit_time;
    void *inverted_function_table;
    u64 inverted_function_table_lock;
    u32 active_threads_high_watermark;
    u32 large_private_vad_count;
    u64 thread_list_lock;
    void *wnf_context;
    void *server_silo;
    u8 signature_level;
    u8 section_signature_level;
    u8 protection;
    u8 hang_count_and_prefilter_flags;
    u32 flags3;
    s32 device_asid;
    u32 device_asid_padding;
    void *svm_data;
    u64 svm_process_lock;
    u64 svm_lock;
    struct whisky_nt_list_entry_layout svm_process_device_list_head;
    u64 last_freeze_interrupt_time;
    void *disk_counters;
    void *pico_context;
    void *enclave_table;
    u64 enclave_number;
    u64 enclave_lock;
    u32 high_priority_faults_allowed;
    u32 high_priority_faults_padding;
    void *energy_context;
    void *vm_context;
    u64 sequence_number;
    u64 create_interrupt_time;
    u64 create_unbiased_interrupt_time;
    u64 total_unbiased_frozen_time;
    u64 last_app_state_update_time;
    u64 last_app_state_uptime;
    u64 shared_commit_charge;
    u64 shared_commit_lock;
    struct whisky_nt_list_entry_layout shared_commit_links;
    u64 allowed_cpu_sets;
    u64 default_cpu_sets;
    void *disk_io_attribution;
    void *dxg_process;
    u32 win32k_filter_set;
    u32 win32k_filter_padding;
    u64 process_timer_delay;
    u32 timer_sets;
    u32 timer2_sets;
    u32 thread_timer_sets;
    u32 timer_set_padding;
    u64 virtual_timer_list_lock;
    struct whisky_nt_list_entry_layout virtual_timer_list_head;
    u8 wake_info[0x30];
    u32 mitigation_flags;
    u32 mitigation_flags2;
    void *partition_object;
    u64 security_domain;
    u64 parent_security_domain;
    void *coverage_sampler_context;
    void *mm_hot_patch_context;
    void *dynamic_eh_continuation_targets_tree;
    u64 dynamic_eh_continuation_targets_lock;
    u8 dynamic_enforced_cet_compatible_ranges[0x10];
    u32 disabled_component_flags;
    u32 disabled_component_padding;
    u64 path_redirection_hashes[3];
};

static_assert(sizeof(struct whisky_nt_kaffinity_ex_layout) == 0xa8);
static_assert(sizeof(struct whisky_nt_kprocess_layout) == 0x438);
static_assert(offsetof(struct whisky_nt_kprocess_layout, directory_table_base) == 0x28);
static_assert(offsetof(struct whisky_nt_kprocess_layout, thread_list_head) == 0x30);
static_assert(offsetof(struct whisky_nt_kprocess_layout, affinity) == 0x50);
static_assert(offsetof(struct whisky_nt_kprocess_layout, active_processors) == 0x170);
static_assert(offsetof(struct whisky_nt_kprocess_layout, process_list_entry) == 0x350);
static_assert(offsetof(struct whisky_nt_kprocess_layout, user_directory_table_base) == 0x388);
static_assert(sizeof(struct whisky_nt_eprocess_layout) == 0xa40);
static_assert(offsetof(struct whisky_nt_eprocess_layout, vm_support) == 0x680);
static_assert(offsetof(struct whisky_nt_eprocess_layout, unique_process_id) == 0x440);
static_assert(offsetof(struct whisky_nt_eprocess_layout, create_time) == 0x468);
static_assert(offsetof(struct whisky_nt_eprocess_layout, cookie) == 0x528);
static_assert(offsetof(struct whisky_nt_eprocess_layout, active_process_links) == 0x448);
static_assert(offsetof(struct whisky_nt_eprocess_layout, flags) == 0x464);
static_assert(offsetof(struct whisky_nt_eprocess_layout, inherited_from_unique_process_id) == 0x540);
static_assert(offsetof(struct whisky_nt_eprocess_layout, image_file_name) == 0x5a8);
static_assert(offsetof(struct whisky_nt_eprocess_layout, se_audit_process_creation_info) == 0x5c0);
static_assert(offsetof(struct whisky_nt_eprocess_layout, thread_list_head) == 0x5e0);
static_assert(offsetof(struct whisky_nt_eprocess_layout, exit_status) == 0x7d4);
static_assert(offsetof(struct whisky_nt_eprocess_layout, energy_context) == 0x8e8);

struct whisky_nt_ularge_integer_parts_layout {
    u32 low_part;
    u32 high_part;
};

union whisky_nt_ularge_integer_layout {
    struct whisky_nt_ularge_integer_parts_layout u;
    u64 quad_part;
    struct {
        u32 low_part;
        u32 high_part;
    } __packed;
};

struct whisky_nt_ktimer_layout {
    struct whisky_nt_dispatcher_header_layout header;
    union whisky_nt_ularge_integer_layout due_time;
    struct whisky_nt_list_entry_layout timer_list_entry;
    struct whisky_nt_kdpc_layout *dpc;
    u16 processor;
    u16 timer_type;
    u32 period;
};

struct whisky_nt_kwait_block_layout {
    struct whisky_nt_list_entry_layout wait_list_entry;
    u8 wait_type;
    u8 block_state;
    u16 wait_key;
    s32 spare_long;
    union {
        struct whisky_nt_kthread_layout *thread;
        struct whisky_nt_kqueue_layout *notification_queue;
    };
    void *object;
    void *spare_ptr;
};

struct whisky_nt_group_affinity_layout {
    u64 mask;
    u16 group;
    u16 reserved[3];
};

struct whisky_nt_kapc_layout {
    u8 type;
    u8 spare_byte0;
    u8 size;
    u8 spare_byte1;
    u32 spare_long0;
    struct whisky_nt_kthread_layout *thread;
    struct whisky_nt_list_entry_layout apc_list_entry;
    void *reserved[3];
    void *normal_context;
    void *system_argument1;
    void *system_argument2;
    s8 apc_state_index;
    s8 apc_mode;
    u8 inserted;
    u8 padding_53[5];
};

struct whisky_nt_kevent_layout {
    struct whisky_nt_dispatcher_header_layout header;
};

struct whisky_nt_kthread_layout {
    struct whisky_nt_dispatcher_header_layout header;
    void *s_list_fault_address;
    u64 quantum_target;
    void *initial_stack;
    void *stack_limit;
    void *stack_base;
    u64 thread_lock;
    u64 cycle_time;
    u32 current_run_time;
    u32 expected_run_time;
    void *kernel_stack;
    struct whisky_nt_xsave_format_layout *state_save_area;
    struct whisky_nt_kscheduling_group_layout *scheduling_group;
    union whisky_nt_kwait_status_register_layout wait_register;
    u8 running;
    u8 alerted[2];
    union {
        s32 misc_flags;
        struct {
            u32 auto_boost_active : 1;
            u32 ready_transition : 1;
            u32 wait_next : 1;
            u32 system_affinity_active : 1;
            u32 alertable : 1;
            u32 user_stack_walk_active : 1;
            u32 apc_interrupt_request : 1;
            u32 quantum_end_migrate : 1;
            u32 ums_directed_switch_enable : 1;
            u32 timer_active : 1;
            u32 system_thread : 1;
            u32 process_detach_active : 1;
            u32 callout_active : 1;
            u32 scb_ready_queue : 1;
            u32 apc_queueable : 1;
            u32 reserved_stack_in_use : 1;
            u32 ums_performing_syscall : 1;
            u32 timer_suspended : 1;
            u32 suspended_wait_mode : 1;
            u32 suspend_scheduler_apc_wait : 1;
            u32 cet_user_shadow_stack : 1;
            u32 bypass_process_freeze : 1;
            u32 reserved : 10;
        } __packed;
    };
    union {
        s32 thread_flags;
        struct {
            u32 thread_flags_spare : 2;
            u32 auto_alignment : 1;
            u32 disable_boost : 1;
            u32 alerted_by_thread_id : 1;
            u32 quantum_donation : 1;
            u32 enable_stack_swap : 1;
            u32 gui_thread : 1;
            u32 disable_quantum : 1;
            u32 charge_only_scheduling_group : 1;
            u32 defer_preemption : 1;
            u32 queue_defer_preemption : 1;
            u32 force_defer_schedule : 1;
            u32 shared_ready_queue_affinity : 1;
            u32 freeze_count : 1;
            u32 termination_apc_request : 1;
            u32 auto_boost_entries_exhausted : 1;
            u32 kernel_stack_resident : 1;
            u32 terminate_request_reason : 2;
            u32 process_stack_count_decremented : 1;
            u32 restricted_gui_thread : 1;
            u32 vp_backing_thread : 1;
            u32 thread_flags_spare2 : 1;
            u32 etw_stack_trace_apc_inserted : 8;
        } __packed;
    };
    u8 tag;
    u8 system_hetero_cpu_policy;
    struct {
        u8 user_hetero_cpu_policy : 7;
        u8 explicit_system_hetero_cpu_policy : 1;
    } __packed;
    union {
        u8 spec_ctrl;
        struct {
            u8 running_non_retpoline_code : 1;
            u8 spec_ctrl_spare : 7;
        } __packed;
    };
    u32 system_call_number;
    u32 ready_time;
    void *first_argument;
    struct whisky_nt_ktrap_frame_layout *trap_frame;
    union {
        struct whisky_nt_kapc_state_layout apc_state;
        struct {
            u8 apc_state_fill[43];
            s8 priority;
            u32 user_ideal_processor;
        } __packed;
    };
    s64 wait_status;
    struct whisky_nt_kwait_block_layout *wait_block_list;
    union {
        struct whisky_nt_list_entry_layout wait_list_entry;
        struct whisky_nt_single_list_entry_layout swap_list_entry;
    };
    struct whisky_nt_dispatcher_header_layout *queue;
    void *teb;
    u64 relative_timer_bias;
    struct whisky_nt_ktimer_layout timer;
    union {
        struct whisky_nt_kwait_block_layout wait_block[4];
        struct {
            u8 wait_block_fill11[176];
            struct whisky_nt_ums_control_block_layout *ucb;
            struct whisky_nt_kums_context_header_layout *uch;
        } __packed;
        struct {
            u8 wait_block_fill7[164];
            u32 combined_apc_disable;
        } __packed;
        struct {
            u8 wait_block_fill10[136];
            void *win32_thread;
            u8 padding_90[20];
            s16 kernel_apc_disable;
            s16 special_apc_disable;
        } __packed;
        struct {
            u8 wait_block_fill6[116];
            u32 wait_time;
        } __packed;
        struct {
            u8 wait_block_fill9[88];
            struct whisky_nt_xstate_save_layout *x_state_save;
        } __packed;
        struct {
            u8 wait_block_fill5[68];
            u8 state;
            s8 spare13;
            u8 wait_irql;
            s8 wait_mode;
        } __packed;
        struct {
            u8 wait_block_fill8[40];
            struct whisky_nt_kthread_counters_layout *thread_counters;
        } __packed;
        struct {
            u8 wait_block_fill4[20];
            u32 context_switches;
        } __packed;
    };
    union {
        s32 thread_flags2;
        struct {
            u32 bam_qos_level : 8;
            u32 thread_flags2_reserved : 24;
        } __packed;
    };
    u32 spare21;
    struct whisky_nt_list_entry_layout queue_list_entry;
    union {
        u32 next_processor;
        struct {
            u32 next_processor_number : 31;
            u32 shared_ready_queue : 1;
        } __packed;
    };
    s32 queue_priority;
    struct whisky_nt_kprocess_layout *process;
    union {
        struct whisky_nt_group_affinity_layout user_affinity;
        struct {
            u8 user_affinity_fill[10];
            s8 previous_mode;
            s8 base_priority;
            s8 priority_decrement;
            u8 preempted;
            u8 adjust_reason;
            s8 adjust_increment;
        } __packed;
        struct {
            u8 padding_0[12];
            u8 foreground_boost : 4;
            u8 unusual_boost : 4;
        } __packed;
    };
    u64 affinity_version;
    union {
        struct whisky_nt_group_affinity_layout affinity;
        struct {
            u8 affinity_fill[10];
            u8 apc_state_index;
            u8 wait_block_count;
            u32 ideal_processor;
        } __packed;
    };
    u64 npx_state;
    union {
        struct whisky_nt_kapc_state_layout saved_apc_state;
        struct {
            u8 saved_apc_state_fill[43];
            u8 wait_reason;
            s8 suspend_count;
            s8 saturation;
            u16 s_list_fault_count;
        } __packed;
    };
    union {
        struct whisky_nt_kapc_layout scheduler_apc;
        struct {
            u8 scheduler_apc_fill5[83];
            u8 callback_nesting_level;
            u32 user_time;
        } __packed;
        struct {
            u8 scheduler_apc_fill4[72];
            void *lego_data;
        } __packed;
        struct {
            u8 scheduler_apc_fill3[64];
            struct whisky_nt_kprcb_layout *wait_prcb;
        } __packed;
        struct {
            u8 scheduler_apc_fill2[4];
            u32 kernel_time;
        } __packed;
        struct {
            u8 scheduler_apc_fill1[3];
            u8 quantum_reset;
        } __packed;
        struct {
            u8 scheduler_apc_fill0[1];
            u8 resource_index;
        } __packed;
    };
    struct whisky_nt_kevent_layout suspend_event;
    struct whisky_nt_list_entry_layout thread_list_entry;
    struct whisky_nt_list_entry_layout mutant_list_head;
    u8 ab_entry_summary;
    u8 ab_wait_entry_count;
    u8 ab_allocation_region_count;
    s8 system_priority;
    u32 secure_thread_cookie;
    struct whisky_nt_klock_entry_layout *lock_entries;
    struct whisky_nt_single_list_entry_layout propagate_boosts_entry;
    struct whisky_nt_single_list_entry_layout io_self_boosts_entry;
    u8 priority_floor_counts[16];
    u8 priority_floor_counts_reserved[16];
    u32 priority_floor_summary;
    s32 ab_completed_io_boost_count;
    s32 ab_completed_io_qos_boost_count;
    s16 ke_reference_count;
    u8 ab_orphaned_entry_summary;
    u8 ab_owned_entry_count;
    u32 foreground_loss_time;
    u8 padding_36c[4];
    union {
        struct whisky_nt_list_entry_layout global_foreground_list_entry;
        struct {
            struct whisky_nt_single_list_entry_layout foreground_dpc_stack_list_entry;
            u64 in_global_foreground_list;
        } __packed;
    };
    s64 read_operation_count;
    s64 write_operation_count;
    s64 other_operation_count;
    s64 read_transfer_count;
    s64 write_transfer_count;
    s64 other_transfer_count;
    struct whisky_nt_kscb_layout *queued_scb;
    u32 thread_timer_delay;
    union {
        s32 thread_flags3;
        struct {
            u32 thread_flags3_reserved : 8;
            u32 ppm_policy : 2;
            u32 thread_flags3_reserved2 : 22;
        } __packed;
    };
    u64 tracing_private[1];
    void *scheduler_assist;
    void *ab_wait_object;
    u32 reserved_previous_ready_time_value;
    u8 padding_3dc[4];
    u64 kernel_wait_time;
    u64 user_wait_time;
    union {
        struct whisky_nt_list_entry_layout global_update_vp_thread_priority_list_entry;
        struct {
            struct whisky_nt_single_list_entry_layout update_vp_thread_priority_dpc_stack_list_entry;
            u64 in_global_update_vp_thread_priority_list;
        } __packed;
    };
    s32 scheduler_assist_priority_floor;
    u32 spare28;
    u64 end_padding[5];
};

struct whisky_nt_large_integer_parts_layout {
    u32 low_part;
    s32 high_part;
};

union whisky_nt_large_integer_layout {
    struct whisky_nt_large_integer_parts_layout u;
    s64 quad_part;
    struct {
        u32 low_part;
        s32 high_part;
    } __packed;
};

struct whisky_nt_client_id_layout {
    void *unique_process;
    void *unique_thread;
};

struct whisky_nt_ksemaphore_layout {
    struct whisky_nt_dispatcher_header_layout header;
    s32 limit;
    u8 padding_1c[4];
};

union whisky_nt_ps_client_security_context_layout {
    u64 impersonation_data;
    void *impersonation_token;
    struct {
        u64 impersonation_level : 2;
        u64 effective_only : 1;
    } __packed;
};

struct whisky_nt_ex_rundown_ref_layout {
    union {
        u64 count;
        void *ptr;
    };
};

struct whisky_nt_ex_push_lock_layout {
    union {
        u64 value;
        void *ptr;
        struct {
            u64 locked : 1;
            u64 waiting : 1;
            u64 waking : 1;
            u64 multiple_shared : 1;
            u64 shared : 60;
        } __packed;
    };
};

struct whisky_nt_ps_property_set_layout {
    struct whisky_nt_list_entry_layout list_head;
    u64 lock;
};

struct whisky_nt_rtl_balanced_node_layout {
    union {
        struct whisky_nt_rtl_balanced_node_layout *children[2];
        struct {
            struct whisky_nt_rtl_balanced_node_layout *left;
            struct whisky_nt_rtl_balanced_node_layout *right;
        } __packed;
    };
    union {
        u64 parent_value;
        struct {
            u8 balance : 2;
        } __packed;
        struct {
            u8 red : 1;
        } __packed;
    };
};

struct whisky_nt_klock_entry_lock_state_layout {
    union {
        void *lock_state;
        struct {
            u64 cross_thread_releasable : 1;
            u64 busy : 1;
            u64 reserved : 61;
            u64 in_tree : 1;
        } __packed;
    };
    union {
        void *session_state;
        struct {
            u32 session_id;
            u32 session_pad;
        } __packed;
    };
};

struct whisky_nt_rtl_rb_tree_layout {
    struct whisky_nt_rtl_balanced_node_layout *root;
    union {
        struct whisky_nt_rtl_balanced_node_layout *min;
        struct {
            u8 encoded : 1;
        } __packed;
    };
};

union whisky_nt_klock_entry_boost_bitmap_layout {
    u32 all_fields;
    struct {
        u32 all_boosts : 17;
        u32 reserved : 15;
    } __packed;
    struct {
        u16 cpu_boosts_bitmap : 15;
        u16 io_boost : 1;
        u16 io_qos_boost : 1;
        u16 io_normal_priority_waiter_count : 8;
        u16 io_qos_waiter_count : 7;
    } __packed;
};

struct whisky_nt_klock_entry_layout {
    union {
        struct whisky_nt_rtl_balanced_node_layout tree_node;
        struct whisky_nt_single_list_entry_layout free_list_entry;
    };
    union {
        u32 entry_flags;
        struct {
            u32 static_state : 8;
            u32 all_flags : 24;
        } __packed;
        struct {
            u8 entry_offset;
            u8 thread_local_flags;
            u8 acquired_byte;
            u8 cross_thread_flags;
        } __packed;
        struct {
            u8 padding_0[1];
            u8 waiting_bit : 1;
            u8 spare0 : 7;
            u8 acquired_bit : 1;
            u8 : 7;
            u8 head_node_bit : 1;
            u8 io_priority_bit : 1;
            u8 io_qos_waiter : 1;
            u8 spare1 : 5;
        } __packed;
    };
    u32 spare_flags;
    union {
        struct whisky_nt_klock_entry_lock_state_layout lock_state;
        struct {
            void *lock_unsafe;
            void *session_state;
        } __packed;
        struct {
            u8 cross_thread_releasable_and_busy_byte;
            u8 reserved[6];
            u8 in_tree_byte;
            u32 session_id;
            u32 session_pad;
        } __packed;
    };
    union {
        struct whisky_nt_rtl_rb_tree_layout owner_tree;
        s8 cpu_priority_key;
    };
    struct whisky_nt_rtl_rb_tree_layout waiter_tree;
    u64 entry_lock;
    union whisky_nt_klock_entry_boost_bitmap_layout boost_bitmap;
    u32 spare_pad;
};

struct whisky_nt_ethread_layout {
    struct whisky_nt_kthread_layout tcb;
    union whisky_nt_large_integer_layout create_time;
    union {
        struct whisky_nt_list_entry_layout keyed_wait_chain;
        union whisky_nt_large_integer_layout exit_time;
    };
    union {
        struct whisky_nt_list_entry_layout post_block_list;
        struct {
            void *forward_link_shadow;
            void *start_address;
        } __packed;
    };
    union {
        struct whisky_nt_termination_port_layout *termination_port;
        struct whisky_nt_ethread_layout *reaper_link;
        void *keyed_wait_value;
    };
    u64 active_timer_list_lock;
    struct whisky_nt_list_entry_layout active_timer_list_head;
    struct whisky_nt_client_id_layout cid;
    union {
        struct whisky_nt_ksemaphore_layout keyed_wait_semaphore;
        struct whisky_nt_ksemaphore_layout alpc_wait_semaphore;
    };
    union whisky_nt_ps_client_security_context_layout client_security;
    struct whisky_nt_list_entry_layout irp_list;
    u64 top_level_irp;
    struct whisky_nt_device_object_layout *device_to_verify;
    void *win32_start_address;
    void *charge_only_session;
    void *legacy_power_object;
    struct whisky_nt_list_entry_layout thread_list_entry;
    struct whisky_nt_ex_rundown_ref_layout rundown_protect;
    struct whisky_nt_ex_push_lock_layout thread_lock;
    u32 read_cluster_size;
    s32 mm_lock_ordering;
    union {
        u32 cross_thread_flags;
        struct {
            u32 terminated : 1;
            u32 thread_inserted : 1;
            u32 hide_from_debugger : 1;
            u32 active_impersonation_info : 1;
            u32 hard_errors_are_disabled : 1;
            u32 break_on_termination : 1;
            u32 skip_creation_msg : 1;
            u32 skip_termination_msg : 1;
            u32 copy_token_on_open : 1;
            u32 thread_io_priority : 3;
            u32 thread_page_priority : 3;
            u32 rundown_fail : 1;
            u32 ums_force_queue_termination : 1;
            u32 indirect_cpu_sets : 1;
            u32 disable_dynamic_code_opt_out : 1;
            u32 explicit_case_sensitivity : 1;
            u32 pico_notify_exit : 1;
            u32 dbg_wer_user_report_active : 1;
            u32 forced_self_trim_active : 1;
            u32 sampling_coverage : 1;
            u32 reserved_cross_thread_flags : 8;
        } __packed;
    };
    union {
        u32 same_thread_passive_flags;
        struct {
            u32 active_ex_worker : 1;
            u32 memory_maker : 1;
            u32 store_lock_thread : 2;
            u32 cloned_thread : 1;
            u32 keyed_event_in_use : 1;
            u32 self_terminate : 1;
            u32 respect_io_priority : 1;
            u32 active_page_lists : 1;
            u32 secure_context : 1;
            u32 zero_page_thread : 1;
            u32 workload_class : 1;
            u32 reserved_same_thread_passive_flags : 20;
        } __packed;
    };
    union {
        u32 same_thread_apc_flags;
        struct {
            u8 owns_process_address_space_exclusive : 1;
            u8 owns_process_address_space_shared : 1;
            u8 hard_fault_behavior : 1;
            u8 start_address_invalid : 1;
            u8 etw_callout_active : 1;
            u8 suppress_symbol_load : 1;
            u8 prefetching : 1;
            u8 owns_vad_exclusive : 1;
            u8 system_page_priority_active : 1;
            u8 system_page_priority : 3;
            u8 allow_user_writes_to_executable_memory : 1;
            u8 allow_kernel_writes_to_executable_memory : 1;
            u8 owns_vad_shared : 1;
        } __packed;
    };
    u8 cache_manager_active;
    u8 disable_page_fault_clustering;
    u8 active_fault_count;
    u8 lock_order_state;
    u32 performance_count_low_reserved;
    s32 performance_count_high_reserved;
    u64 alpc_message_id;
    union {
        void *alpc_message;
        u32 alpc_receive_attribute_set;
    };
    struct whisky_nt_list_entry_layout alpc_wait_list_entry;
    s32 exit_status;
    u32 cache_manager_count;
    u32 io_boost_count;
    u32 io_qos_boost_count;
    u32 io_qos_throttle_count;
    u32 kernel_stack_reference;
    struct whisky_nt_list_entry_layout boost_list;
    struct whisky_nt_list_entry_layout deboost_list;
    u64 boost_list_lock;
    u64 irp_list_lock;
    void *reserved_for_synch_tracking;
    struct whisky_nt_single_list_entry_layout cm_callback_list_head;
    void *activity_id;
    struct whisky_nt_single_list_entry_layout se_learning_mode_list_head;
    void *verifier_context;
    void *adjusted_client_token;
    void *work_on_behalf_thread;
    struct whisky_nt_ps_property_set_layout property_set;
    void *pico_context;
    u64 user_fs_base;
    u64 user_gs_base;
    struct whisky_nt_thread_energy_values_layout *energy_values;
    union {
        u64 selected_cpu_sets;
        u64 *selected_cpu_sets_indirect;
    };
    struct whisky_nt_ejob_layout *silo;
    struct whisky_nt_unicode_string_layout *thread_name;
    struct whisky_nt_context_layout *set_context_state;
    u32 last_expected_run_time;
    u32 heap_data;
    struct whisky_nt_list_entry_layout owner_entry_list_head;
    u64 disowned_owner_entry_list_lock;
    struct whisky_nt_list_entry_layout disowned_owner_entry_list_head;
    struct whisky_nt_klock_entry_layout lock_entries[6];
    void *cm_dbg_info;
};

/* KPCR/KPRCB extent and tail fields remain provisional.
 * Target entry disassembly records the active GDTR, IDTR,
 * TR and LDTR state, writes 0x1f80 to KPRCB.MxCsr at PRCB+0, and installs the
 * KPCR base at PRCB-0x180. Other corroborated offsets are KPCR.Self at +0x18,
 * KPCR.CurrentPrcb at GS:[0x20], KPCR.Prcb at +0x180, and
 * KPRCB.CurrentThread at PRCB+8 (GS:[0x188]). */
struct whisky_nt_dpc_data_layout {
    struct whisky_nt_list_entry_layout dpc_list_head;
    u64 dpc_lock;
    u32 dpc_queue_depth;
    u32 dpc_count;
    u64 reserved_20;
};

/* KeGetCurrentNodeNumber follows CurrentPrcb->ParentNode->NodeNumber.
 * Only the verified prefix of KNODE is exposed here. */
struct whisky_nt_knode_prefix {
    u8 reserved[0x92];
    u16 number;
};
static_assert(offsetof(struct whisky_nt_knode_prefix, number) == 0x92);

struct whisky_nt_kprcb_layout {
    u32 mxcsr;
    u32 reserved_prefix;
    struct whisky_nt_ethread_layout *current_thread;
    u8 to_nesting_level[0x20 - 0x10];
    u8 nesting_level;
    u8 to_processor_number[0x24 - 0x21];
    u32 number;
    u8 to_parent_node[0xc0 - 0x28];
    struct whisky_nt_knode_prefix *parent_node;
    u8 to_processor_group[0xd0 - 0xc8];
    u8 group;
    u8 group_index;
    u8 to_speculation_shadow[0xf8 - 0xd2];
    u8 speculation_flags;
    u8 speculation_pending;
    u8 spec_ctrl;
    u8 spec_ctrl_target;
    u8 speculation_features;
    u8 spec_ctrl_desired;
    u16 speculation_state;
    u8 to_descriptor_registers[0x170 - 0x100];
    u16 task_register;
    u16 ldt_register;
    u16 reserved_ldt_register;
    u8 to_dpc_data[0x30c0 - 0x176];
    struct whisky_nt_dpc_data_layout dpc_data[2];
    u8 to_whea[0x8320 - 0x3110];
    struct whisky_whea_cpu *whea;
    u8 remaining[0xaf00 - 0x8328];
};

struct whisky_nt_kpcr_layout {
    unsigned long gdt_base;
    u64 tss_base;
    u64 interrupt_scratch;
    struct whisky_nt_kpcr_layout *self;
    struct whisky_nt_kprcb_layout *current_prcb;
    u8 to_idt_base[0x38 - 0x28];
    unsigned long idt_base;
    u8 to_embedded_prcb[0x180 - 0x40];
    struct whisky_nt_kprcb_layout prcb;
};

#define WHISKY_NT_KPCR_RUNTIME_MAGIC 0x5748534b594b5052ULL
struct whisky_nt_kpcr_storage_layout {
    struct whisky_nt_kpcr_layout kpcr;
    u64 runtime_magic;
    u32 import_depth;
    u32 reserved_runtime;
    u64 saved_fs_base;
    unsigned long import_return[256];
    u64 import_saved_rax[256];
    u64 import_saved_rdi[256];
    u64 import_saved_rsi[256];
    u64 import_saved_rcx[256];
    u64 import_saved_rdx[256];
    u64 import_saved_r8[256];
    u64 import_saved_r9[256];
    u64 import_saved_r12[256];
    struct whisky_nt_import_caller *import_caller;
};

static_assert(offsetof(struct whisky_nt_kpcr_storage_layout, import_caller) == 0xf898);
static_assert(sizeof(struct whisky_nt_kpcr_storage_layout) <= 0x10000);

/* Internal consistency checks for the declared layouts. These do not upgrade
 * fields sourced from the Age-mismatched PDB to exact-target evidence. */
static_assert(sizeof(struct whisky_nt_dispatcher_header_layout) == 0x18);
static_assert(sizeof(struct whisky_nt_guarded_mutex_layout) == 0x38);
static_assert(offsetof(struct whisky_nt_guarded_mutex_layout, owner) == 0x8);
static_assert(offsetof(struct whisky_nt_guarded_mutex_layout, contention) == 0x10);
static_assert(offsetof(struct whisky_nt_guarded_mutex_layout, gate_header) == 0x18);
static_assert(offsetof(struct whisky_nt_guarded_mutex_layout, old_irql) == 0x30);
static_assert(sizeof(struct whisky_nt_kapc_state_layout) == 0x30);
static_assert(sizeof(struct whisky_nt_kwait_block_layout) == 0x30);
static_assert(sizeof(struct whisky_nt_kapc_layout) == 0x58);
static_assert(sizeof(struct whisky_nt_ktimer_layout) == 0x40);
static_assert(sizeof(struct whisky_nt_group_affinity_layout) == 0x10);
static_assert(sizeof(struct whisky_nt_ksemaphore_layout) == 0x20);
static_assert(sizeof(struct whisky_nt_kevent_layout) == 0x18);
static_assert(sizeof(struct whisky_nt_rtl_balanced_node_layout) == 0x18);
static_assert(sizeof(struct whisky_nt_rtl_rb_tree_layout) == 0x10);
static_assert(sizeof(struct whisky_nt_klock_entry_layout) == 0x60);
static_assert(sizeof(struct whisky_nt_kthread_layout) == 0x430);
static_assert(offsetof(struct whisky_nt_kthread_layout, previous_mode) == 0x232);
static_assert(offsetof(struct whisky_nt_kthread_layout, kernel_apc_disable) == 0x1e4);
static_assert(offsetof(struct whisky_nt_kthread_layout, special_apc_disable) == 0x1e6);
static_assert(sizeof(struct whisky_nt_ethread_layout) == 0x898);
static_assert(offsetof(struct whisky_nt_ethread_layout, cross_thread_flags) == 0x510);
static_assert(offsetof(struct whisky_nt_ethread_layout, io_boost_count) == 0x550);
static_assert(offsetof(struct whisky_nt_ethread_layout, silo) == 0x608);
static_assert(offsetof(struct whisky_nt_eprocess_layout, server_silo) == 0x870);
static_assert(offsetof(struct whisky_nt_eprocess_layout, job) == 0x510);
static_assert(offsetof(struct whisky_nt_kprcb_layout, nesting_level) == 0x20);
static_assert(offsetof(struct whisky_nt_kprcb_layout, whea) == 0x8320);
static_assert(sizeof(struct whisky_nt_kprcb_layout) == 0xaf00);
static_assert(sizeof(struct whisky_nt_dpc_data_layout) == 0x28);
static_assert(sizeof(struct whisky_nt_kpcr_layout) == 0xb080);
static_assert(offsetof(struct whisky_nt_kprcb_layout, mxcsr) == 0x0);
static_assert(offsetof(struct whisky_nt_kprcb_layout, number) == 0x24);
static_assert(offsetof(struct whisky_nt_kprcb_layout, parent_node) == 0xc0);
static_assert(offsetof(struct whisky_nt_kprcb_layout, group) == 0xd0);
static_assert(offsetof(struct whisky_nt_ethread_layout, activity_id) == 0x5a0);
static_assert(offsetof(struct whisky_nt_ethread_layout, device_to_verify) == 0x4c8);
static_assert(offsetof(struct whisky_nt_kprcb_layout, group_index) == 0xd1);
static_assert(offsetof(struct whisky_nt_kprcb_layout, task_register) == 0x170);
static_assert(offsetof(struct whisky_nt_kprcb_layout, ldt_register) == 0x172);
static_assert(offsetof(struct whisky_nt_kprcb_layout, speculation_flags) == 0xf8);
static_assert(offsetof(struct whisky_nt_kprcb_layout, spec_ctrl) == 0xfa);
static_assert(offsetof(struct whisky_nt_kprcb_layout, spec_ctrl_target) == 0xfb);
static_assert(offsetof(struct whisky_nt_kprcb_layout, speculation_features) == 0xfc);
static_assert(offsetof(struct whisky_nt_kprcb_layout, spec_ctrl_desired) == 0xfd);
static_assert(offsetof(struct whisky_nt_kprcb_layout, speculation_state) == 0xfe);
static_assert(offsetof(struct whisky_nt_kprcb_layout, dpc_data) == 0x30c0);
static_assert(offsetof(struct whisky_nt_kpcr_layout, gdt_base) == 0x0);
static_assert(offsetof(struct whisky_nt_kpcr_layout, tss_base) == 0x8);
static_assert(offsetof(struct whisky_nt_kpcr_layout, interrupt_scratch) == 0x10);
static_assert(offsetof(struct whisky_nt_kpcr_layout, self) == 0x18);
static_assert(offsetof(struct whisky_nt_kpcr_layout, current_prcb) == 0x20);
static_assert(offsetof(struct whisky_nt_kpcr_layout, idt_base) == 0x38);
static_assert(offsetof(struct whisky_nt_kpcr_layout, prcb) == 0x180);
static_assert(offsetof(struct whisky_nt_kprcb_layout, current_thread) == 0x8);
static_assert(offsetof(struct whisky_nt_kthread_layout, header) == 0x000);
static_assert(offsetof(struct whisky_nt_kthread_layout, initial_stack) == 0x028);
static_assert(offsetof(struct whisky_nt_kthread_layout, kernel_stack) == 0x058);
static_assert(offsetof(struct whisky_nt_kthread_layout, apc_state) == 0x098);
static_assert(offsetof(struct whisky_nt_kthread_layout, timer) == 0x100);
static_assert(offsetof(struct whisky_nt_kthread_layout, wait_block) == 0x140);
static_assert(offsetof(struct whisky_nt_kthread_layout, process) == 0x220);
static_assert(offsetof(struct whisky_nt_kthread_layout, user_affinity) == 0x228);
static_assert(offsetof(struct whisky_nt_kthread_layout, affinity) == 0x240);
static_assert(offsetof(struct whisky_nt_kthread_layout, saved_apc_state) == 0x258);
static_assert(offsetof(struct whisky_nt_kthread_layout, scheduler_apc) == 0x288);
static_assert(offsetof(struct whisky_nt_kthread_layout, suspend_event) == 0x2e0);
static_assert(offsetof(struct whisky_nt_kthread_layout, lock_entries) == 0x320);
static_assert(offsetof(struct whisky_nt_kthread_layout, end_padding) == 0x408);
static_assert(offsetof(struct whisky_nt_ethread_layout, tcb) == 0x000);
static_assert(offsetof(struct whisky_nt_ethread_layout, create_time) == 0x430);
static_assert(offsetof(struct whisky_nt_ethread_layout, cid) == 0x478);
static_assert(offsetof(struct whisky_nt_ethread_layout, client_security) == 0x4a8);
static_assert(offsetof(struct whisky_nt_ethread_layout, exit_status) == 0x548);
static_assert(offsetof(struct whisky_nt_ethread_layout, property_set) == 0x5c8);
static_assert(offsetof(struct whisky_nt_ethread_layout, lock_entries) == 0x650);
static_assert(offsetof(struct whisky_nt_ethread_layout, cm_dbg_info) == 0x890);

#endif
