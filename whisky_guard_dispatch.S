/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/ibt.h>
#include <asm/linkage.h>
#include <asm/nospec-branch.h>

        .text
        SYM_FUNC_START(whisky_guard_check_icall)
        ENDBR
        pushq   %rax
        pushq   %rcx
        pushq   %rdx
        pushq   %r8
        pushq   %r9
        pushq   %rdi
        pushq   %rsi
        movq    %rax, %rdi
        movq    0x38(%rsp), %rsi
        call    whisky_guard_validate_icall
        popq    %rsi
        popq    %rdi
        popq    %r9
        popq    %r8
        popq    %rdx
        popq    %rcx
        popq    %rax
        RET
        SYM_FUNC_END(whisky_guard_check_icall)

        SYM_FUNC_START(whisky_guard_dispatch_icall)
        ENDBR
        pushq   %rax
        pushq   %rcx
        pushq   %rdx
        pushq   %r8
        pushq   %r9
        pushq   %rdi
        pushq   %rsi
        movq    %rax, %rdi
        movq    0x38(%rsp), %rsi
        call    whisky_guard_validate_icall
        popq    %rsi
        popq    %rdi
        popq    %r9
        popq    %r8
        popq    %rdx
        popq    %rcx
        popq    %rax
        /* PE callbacks do not begin with ENDBR64. Preserve the original
         * caller return address while transferring to the validated target
         * without an IBT-checked indirect branch. */
        pushq   %rax
        ANNOTATE_UNRET_SAFE
        RET
        SYM_FUNC_END(whisky_guard_dispatch_icall)
STACK_FRAME_NON_STANDARD whisky_guard_dispatch_icall
