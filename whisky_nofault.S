/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/asm.h>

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
