/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl xstate_extended_save_fixture
.seh_proc xstate_extended_save_fixture
xstate_extended_save_fixture:
    endbr64
    subq $0x118, %rsp
    .seh_stackalloc 0x118
    vmovdqu %ymm6, 0x90(%rsp)
    .seh_savexmm %xmm6, 0x90
    .seh_endprologue
    stmxcsr 0xd0(%rsp)
    movl $0, 0xd8(%rsp)

    vmovdqu original_ymm(%rip), %ymm6
    movl $4, %ecx
    leaq 0x20(%rsp), %rdx
    call *__imp_KeSaveExtendedProcessorState(%rip)
    testl %eax, %eax
    jne .Lsave_failed

    vmovdqu inner_ymm(%rip), %ymm6
    movl $4, %ecx
    leaq 0x58(%rsp), %rdx
    call *__imp_KeSaveExtendedProcessorState(%rip)
    testl %eax, %eax
    jne .Linner_save_failed

    vmovdqu changed_ymm(%rip), %ymm6
    movl 0xd0(%rsp), %eax
    xorl $0x2000, %eax
    movl %eax, 0xd4(%rsp)
    ldmxcsr 0xd4(%rsp)
    leaq 0x58(%rsp), %rcx
    call *__imp_KeRestoreExtendedProcessorState(%rip)
    vmovdqu %ymm6, 0xb0(%rsp)
    stmxcsr 0xdc(%rsp)
    movl 0xdc(%rsp), %eax
    cmpl 0xd4(%rsp), %eax
    jne .Linner_restore_failed
    cmpq $30, 0xb0(%rsp)
    jne .Linner_restore_failed
    cmpq $31, 0xb8(%rsp)
    jne .Linner_restore_failed
    cmpq $22, 0xc0(%rsp)
    jne .Linner_restore_failed
    cmpq $23, 0xc8(%rsp)
    jne .Linner_restore_failed

    leaq 0x20(%rsp), %rcx
    call *__imp_KeRestoreExtendedProcessorState(%rip)
    vmovdqu %ymm6, 0xb0(%rsp)
    stmxcsr 0xdc(%rsp)
    movl 0xdc(%rsp), %eax
    cmpl 0xd4(%rsp), %eax
    jne .Louter_restore_failed
    cmpq $30, 0xb0(%rsp)
    jne .Louter_restore_failed
    cmpq $31, 0xb8(%rsp)
    jne .Louter_restore_failed
    cmpq $12, 0xc0(%rsp)
    jne .Louter_restore_failed
    cmpq $13, 0xc8(%rsp)
    je .Lreturn

.Louter_restore_failed:
    movl $0xc0021011, 0xd8(%rsp)
    jmp .Lreturn
.Linner_restore_failed:
    movl $0xc0021010, %eax
.Linner_save_failed:
    movl %eax, 0xd8(%rsp)
    leaq 0x20(%rsp), %rcx
    call *__imp_KeRestoreExtendedProcessorState(%rip)
    jmp .Lreturn
.Lsave_failed:
    movl %eax, 0xd8(%rsp)
.Lreturn:
    ldmxcsr 0xd0(%rsp)
    vmovdqu 0x90(%rsp), %ymm6
    movl 0xd8(%rsp), %eax
    addq $0x118, %rsp
    ret
.seh_endproc

.section .rdata,"dr"
.p2align 5
original_ymm:
    .quad 10, 11, 12, 13
inner_ymm:
    .quad 20, 21, 22, 23
changed_ymm:
    .quad 30, 31, 32, 33
