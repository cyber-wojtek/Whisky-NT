/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/ibt.h>
#include <asm/linkage.h>
#include <asm/nospec-branch.h>

        .text
        SYM_FUNC_START(whisky_guard_check_icall)
        ENDBR
        pushq   %r12
        pushq   %rax
        pushq   %rcx
        pushq   %rdx
        pushq   %r8
        pushq   %r9
        pushq   %rdi
        pushq   %rsi
        movq    %rax, %rdi
        movq    0x40(%rsp), %rsi
        movq    %fs:0x18, %r12
        movl    $0xc0000100, %ecx
        movq    %fs:0xb090, %rax
        movq    %rax, %rdx
        shrq    $32, %rdx
        wrmsr
        movq    0x28(%rsp), %rdx
        movq    0x20(%rsp), %rcx
        movq    0x18(%rsp), %r8
        movq    0x10(%rsp), %r9
        call    whisky_guard_trace_icall
        movq    0x30(%rsp), %rdi
        movq    0x40(%rsp), %rsi
        call    whisky_guard_validate_icall
        movl    $0xc0000100, %ecx
        movq    %r12, %rax
        movq    %r12, %rdx
        shrq    $32, %rdx
        wrmsr
        popq    %rsi
        popq    %rdi
        popq    %r9
        popq    %r8
        popq    %rdx
        popq    %rcx
        popq    %rax
        popq    %r12
        RET
        SYM_FUNC_END(whisky_guard_check_icall)

        SYM_FUNC_START(whisky_guard_dispatch_icall)
        ENDBR
        pushq   %r12
        pushq   %rax
        pushq   %rcx
        pushq   %rdx
        pushq   %r8
        pushq   %r9
        pushq   %rdi
        pushq   %rsi
        movq    %rax, %rdi
        movq    0x40(%rsp), %rsi
        movq    %fs:0x18, %r12
        movl    $0xc0000100, %ecx
        movq    %fs:0xb090, %rax
        movq    %rax, %rdx
        shrq    $32, %rdx
        wrmsr
        movq    0x28(%rsp), %rdx
        movq    0x20(%rsp), %rcx
        movq    0x18(%rsp), %r8
        movq    0x10(%rsp), %r9
        call    whisky_guard_trace_icall
        movq    0x30(%rsp), %rdi
        movq    0x40(%rsp), %rsi
        call    whisky_guard_validate_icall
        /* The validated target may be an unmodified PE entry without
         * ENDBR64. Convert it to an image-owned ENDBR/direct-jump thunk. */
        movq    0x30(%rsp), %rdi
        call    whisky_nt_require_callback_target
        /* Preserve the helper result as the restored RAX target. */
        movq    %rax, 0x30(%rsp)
        movl    $0xc0000100, %ecx
        movq    %r12, %rax
        movq    %r12, %rdx
        shrq    $32, %rdx
        wrmsr
        popq    %rsi
        popq    %rdi
        popq    %r9
        popq    %r8
        popq    %rdx
        popq    %rcx
        popq    %rax
        popq    %r12
        /* The callback target has been converted to an image-owned
         * ENDBR64 landing pad. Use the same indirect branch policy as
         * the host kernel and retain the guest caller's return address. */
        JMP_NOSPEC rax
        SYM_FUNC_END(whisky_guard_dispatch_icall)
STACK_FRAME_NON_STANDARD whisky_guard_dispatch_icall
