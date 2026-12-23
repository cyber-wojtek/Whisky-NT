/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl DriverEntry
.seh_proc DriverEntry
DriverEntry:
    endbr64
    pushq %rbx
    .seh_pushreg %rbx
    subq $0x30, %rsp
    .seh_stackalloc 0x30
    .seh_endprologue
    movq %rcx, 0x20(%rsp)
    movq $0x12345678, %rbx
    movq %rsp, %rcx
    leaq .Lunwind_target(%rip), %rdx
    call local_unwind_callee
    movl $0xc0012801, %eax
    jmp .Lentry_return

.Lunwind_target:
    testq %rax, %rax
    jnz .Lwrong_context
    cmpq $0x12345678, %rbx
    jne .Lwrong_context
    cmpl $1, unwind_handler_count(%rip)
    jne .Lwrong_context
    movq 0x20(%rsp), %rcx
    movq unload_pointer(%rip), %rdx
    movq %rdx, 0x68(%rcx)
    jmp .Lentry_return

.Lwrong_context:
    movl $0xc0012802, %eax
.Lentry_return:
    addq $0x30, %rsp
    popq %rbx
    ret
.seh_endproc

.seh_proc local_unwind_callee
local_unwind_callee:
    pushq %rbx
    .seh_pushreg %rbx
    subq $0x20, %rsp
    .seh_stackalloc 0x20
    .seh_endprologue
    movq $0x11223344, %rbx
    call *__imp__local_unwind(%rip)
    nop
    addq $0x20, %rsp
    popq %rbx
    ret
    .seh_handler local_unwind_handler, @unwind
.seh_endproc

local_unwind_handler:
    endbr64
    movl $1, %eax                     /* ExceptionContinueSearch */
    cmpl $0xc0000027, (%rcx)          /* STATUS_UNWIND */
    jne .Lhandler_return
    cmpl $2, 4(%rcx)                 /* EXCEPTION_UNWINDING */
    jne .Lhandler_return
    cmpq %rdx, 0x18(%r9)              /* DispatcherContext.EstablisherFrame */
    jne .Lhandler_return
    leaq .Lunwind_target(%rip), %rdx
    cmpq %rdx, 0x20(%r9)              /* DispatcherContext.TargetIp */
    jne .Lhandler_return
    incl unwind_handler_count(%rip)
.Lhandler_return:
    ret

local_unwind_unload:
    endbr64
    ret

.data
.p2align 3
unload_pointer:
    .quad local_unwind_unload
unwind_handler_count:
    .long 0
