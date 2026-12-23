/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl DriverEntry
.seh_proc DriverEntry
DriverEntry:
    endbr64
    subq $0x68, %rsp
    .seh_stackalloc 0x68
    .seh_endprologue
    movq %rcx, 0x20(%rsp)
    leaq 0x30(%rsp), %r8
    leaq 0x28(%rsp), %r9
    movq $-1, 0x40(%rsp)
    xorl %ecx, %ecx
    movl $2, %edx
    call stack_capture_outer
.Lfirst:
    nop
    cmpw $2, %ax
    jne .Lcount_error
    leaq .Lcapture_return(%rip), %r10
    cmpq %r10, 0x30(%rsp)
    jne .Lframe_error
    leaq .Louter_return(%rip), %r11
    cmpq %r11, 0x38(%rsp)
    jne .Lframe_error
    cmpq $-1, 0x40(%rsp)
    jne .Lframe_error
    addl %r11d, %r10d
    cmpl %r10d, 0x28(%rsp)
    jne .Lhash_error

    leaq 0x30(%rsp), %r8
    xorl %r9d, %r9d
    movl $1, %ecx
    movl $1, %edx
    call stack_capture_outer
    nop
    cmpw $1, %ax
    jne .Lcount_error
    leaq .Louter_return(%rip), %r10
    cmpq %r10, 0x30(%rsp)
    jne .Lframe_error

    leaq 0x30(%rsp), %r8
    leaq 0x28(%rsp), %r9
    movl $2, %ecx
    movl $0x10000, %edx
    movq $-1, 0x38(%rsp)
    call stack_capture_outer
.Lboundary_return:
    nop
    cmpw $1, %ax
    jne .Lcount_error
    leaq .Lboundary_return(%rip), %r10
    cmpq %r10, 0x30(%rsp)
    jne .Lframe_error
    cmpq $-1, 0x38(%rsp)
    jne .Lframe_error
    cmpl %r10d, 0x28(%rsp)
    jne .Lhash_error

    leaq 0x30(%rsp), %r8
    leaq 0x28(%rsp), %r9
    movl $254, %ecx
    movl $1, %edx
    call stack_capture_outer
    nop
    testw %ax, %ax
    jne .Lcount_error
    leaq .Lboundary_return(%rip), %r10
    cmpq %r10, 0x30(%rsp)
    jne .Lframe_error
    cmpl %r10d, 0x28(%rsp)
    jne .Lhash_error

    leaq 0x30(%rsp), %r8
    leaq 0x28(%rsp), %r9
    xorl %ecx, %ecx
    xorl %edx, %edx
    call stack_capture_outer
    nop
    testw %ax, %ax
    jne .Lcount_error
    leaq .Lboundary_return(%rip), %r10
    cmpq %r10, 0x30(%rsp)
    jne .Lframe_error
    cmpl %r10d, 0x28(%rsp)
    jne .Lhash_error

    movq 0x20(%rsp), %rcx
    movq unload_pointer(%rip), %rdx
    movq %rdx, 0x68(%rcx)
    xorl %eax, %eax
    jmp .Ldone
.Lcount_error:
    movl $0xc0012a01, %eax
    jmp .Ldone
.Lframe_error:
    movl $0xc0012a02, %eax
    jmp .Ldone
.Lhash_error:
    movl $0xc0012a03, %eax
.Ldone:
    addq $0x68, %rsp
    ret
.seh_endproc

.seh_proc stack_capture_outer
stack_capture_outer:
    subq $0x28, %rsp
    .seh_stackalloc 0x28
    .seh_endprologue
    call stack_capture_inner
.Louter_return:
    nop
    addq $0x28, %rsp
    ret
.seh_endproc

.seh_proc stack_capture_inner
stack_capture_inner:
    pushq %r12
    .seh_pushreg %r12
    subq $0x40, %rsp
    .seh_stackalloc 0x40
    leaq 0x20(%rsp), %r12
    .seh_setframe %r12, 0x20
    .seh_endprologue
    call *__imp_RtlCaptureStackBackTrace(%rip)
.Lcapture_return:
    nop
    addq $0x40, %rsp
    popq %r12
    ret
.seh_endproc

stack_capture_unload:
    endbr64
    ret

.section .rdata,"dr"
.p2align 3
unload_pointer:
    .quad stack_capture_unload
