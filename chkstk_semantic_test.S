/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl DriverEntry
.seh_proc DriverEntry
DriverEntry:
    endbr64
    pushq %rbx
    .seh_pushreg %rbx
    subq $0x20, %rsp
    .seh_stackalloc 0x20
    .seh_endprologue
    movq %rcx, %rbx
    call test_stack_probe
    testl %eax, %eax
    jne .Lentry_return
    movq unload_pointer(%rip), %rdx
    movq %rdx, 0x68(%rbx)
.Lentry_return:
    addq $0x20, %rsp
    popq %rbx
    ret
.seh_endproc

.seh_proc test_stack_probe
test_stack_probe:
    pushq %rbx
    .seh_pushreg %rbx
    movq %rsp, %rbx
    movl $0x1234, %ecx
    movl $0x2345, %edx
    movl $0x3456, %r8d
    movl $0x4567, %r9d
    movl $0x5678, %r10d
    movl $0x6789, %r11d
    xorl %eax, %eax
    call *__imp___chkstk(%rip)
    testq %rax, %rax
    jne .Lprobe_abi_failure
    movl $0x1100, %eax
    call *__imp___chkstk(%rip)
    cmpq $0x1100, %rax
    jne .Lprobe_abi_failure
    cmpq %rbx, %rsp
    jne .Lprobe_abi_failure
    cmpq $0x1234, %rcx
    jne .Lprobe_abi_failure
    cmpq $0x2345, %rdx
    jne .Lprobe_abi_failure
    cmpq $0x3456, %r8
    jne .Lprobe_abi_failure
    cmpq $0x4567, %r9
    jne .Lprobe_abi_failure
    cmpq $0x5678, %r10
    jne .Lprobe_abi_failure
    cmpq $0x6789, %r11
    jne .Lprobe_abi_failure
    subq %rax, %rsp
    .seh_stackalloc 0x1100
    .seh_endprologue
    movl $0x11223344, (%rsp)
    movl $0x55667788, 0x1000(%rsp)
    cmpl $0x11223344, (%rsp)
    jne .Lprobe_range_failure
    cmpl $0x55667788, 0x1000(%rsp)
    jne .Lprobe_range_failure
    xorl %eax, %eax
    jmp .Lprobe_return
.Lprobe_range_failure:
    movl $0xc0012902, %eax
.Lprobe_return:
    addq $0x1100, %rsp
    popq %rbx
    ret
.Lprobe_abi_failure:
    movl $0xc0012901, %eax
    popq %rbx
    ret
.seh_endproc

chkstk_unload:
    endbr64
    ret

.data
.p2align 3
unload_pointer:
    .quad chkstk_unload
