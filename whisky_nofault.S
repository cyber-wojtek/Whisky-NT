/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/asm.h>
#include <asm/page_types.h>
#include <asm/percpu.h>

/* Kernel-resident NT IOSB writes cannot use copy_to_user_nofault because the
 * target address is intentionally outside the user address limit.  This
 * bounded byte copy uses the host exception table and reports a fault to the
 * caller instead of taking an oops. */
.text
SYM_FUNC_START(whisky_copy_to_kernel_nofault_raw)
        testq   %rdx, %rdx
        jz      .Lsuccess
.Lcopy:
1:      movb    (%rsi), %al
2:      movb    %al, (%rdi)
        incq    %rsi
        incq    %rdi
        decq    %rdx
        jnz     .Lcopy
.Lsuccess:
        xorl    %eax, %eax
        RET
.Lfault:
        movl    $-14, %eax
        RET
        _ASM_EXTABLE(1b, .Lfault)
        _ASM_EXTABLE(2b, .Lfault)
SYM_FUNC_END(whisky_copy_to_kernel_nofault_raw)

/* Exact NT breakpoint leaf. The die notifier accepts this trap only from
 * an active NT execution frame. Linux retains its IDT and #BP entry. */
SYM_FUNC_START(whisky_nt_dbg_breakpoint)
        endbr64
        int3
SYM_INNER_LABEL(whisky_nt_dbg_breakpoint_resume, SYM_L_GLOBAL)
        ANNOTATE_NOENDBR
        RET
SYM_FUNC_END(whisky_nt_dbg_breakpoint)

/* The PE compiler passes the allocation size in RAX and allocates its
 * frame after return. Preserve the argument registers and caller's RSP. */
SYM_FUNC_START(whisky_nt_chkstk)
        endbr64
        subq    $0x10, %rsp
        movq    %r10, 0x00(%rsp)
        movq    %r11, 0x08(%rsp)
        leaq    0x18(%rsp), %r11
        movq    %r11, %r10
        subq    %rax, %r10
        jc      .Lstack_probe_failed
        xorq    %r10, %r11
        cmpq    $PAGE_SIZE, %r11
        jb      .Lstack_probe_done

        /* Both PE execution modes leave the live Linux GS base in place. */
        movq    PER_CPU_VAR(current_task), %r11
        movl    whisky_nt_task_stack_offset(%rip), %r10d
        movq    (%r11,%r10), %r11
        leaq    0x18(%rsp), %r10
        subq    %r11, %r10
        jc      .Lstack_probe_failed
        cmpq    $THREAD_SIZE, %r10
        ja      .Lstack_probe_failed
        cmpq    %rax, %r10
        jb      .Lstack_probe_failed

        leaq    0x18(%rsp), %r11
        movq    %r11, %r10
        subq    %rax, %r10
        andq    $PAGE_MASK, %r10
        andq    $PAGE_MASK, %r11
.Lstack_probe_page:
        subq    $PAGE_SIZE, %r11
1:      testb   %r11b, (%r11)
        cmpq    %r10, %r11
        ja      .Lstack_probe_page
.Lstack_probe_done:
        movq    0x00(%rsp), %r10
        movq    0x08(%rsp), %r11
        addq    $0x10, %rsp
        RET
.Lstack_probe_failed:
        leaq    0x18(%rsp), %rdi
        movq    %rax, %rsi
        andq    $-16, %rsp
        call    whisky_nt_stack_probe_failure
        ud2
        _ASM_EXTABLE(1b, .Lstack_probe_failed)
SYM_FUNC_END(whisky_nt_chkstk)
