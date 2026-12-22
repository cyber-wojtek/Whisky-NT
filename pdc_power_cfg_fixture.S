/* SPDX-License-Identifier: GPL-2.0 */
/* IMAGE_LOAD_CONFIG_DIRECTORY64 through GuardLongJumpTargetCount. The linker supplies the
 * GFID table, count and flags for the CFG-instrumented fixture. */
        .section .rdata,"dr"
        .p2align 3
        .globl _load_config_used
_load_config_used:
        .long 0xc0
        .zero 0x58 - 4
        .quad __security_cookie
        .zero 0x70 - 0x60
        .quad __guard_check_icall_fptr
        .quad __guard_dispatch_icall_fptr
        .quad __guard_fids_table
        .quad __guard_fids_count
        .long __guard_flags
        .zero 0xc0 - (. - _load_config_used)

        .data
        .p2align 3
        .globl __guard_check_icall_fptr
__guard_check_icall_fptr:
        .quad pdc_fixture_unbound_guard
        .globl __guard_dispatch_icall_fptr
__guard_dispatch_icall_fptr:
        .quad pdc_fixture_unbound_guard

        .text
        .p2align 4
pdc_fixture_unbound_guard:
        endbr64
        ud2
