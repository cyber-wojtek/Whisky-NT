/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/linkage.h>
#include <asm/nospec-branch.h>

.text
.macro WHISKY_SEH_CALL_FRAME size
	pushq %rbp
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $(\size + 0x40), %rsp
	movq %r11, \size(%rsp)
	movq %rcx, (\size + 0x08)(%rsp)
	movq %rdx, (\size + 0x10)(%rsp)
	movq %r8, (\size + 0x18)(%rsp)
	movq %r9, (\size + 0x20)(%rsp)
	leaq (\size + 0x28)(%rsp), %rdi
	call whisky_nt_seh_callback_enter
	movq \size(%rsp), %r11
	movq (\size + 0x08)(%rsp), %rcx
	movq (\size + 0x10)(%rsp), %rdx
	movq (\size + 0x18)(%rsp), %r8
	movq (\size + 0x20)(%rsp), %r9
.endm

.macro WHISKY_SEH_LEAVE_FRAME size
	movq %rax, \size(%rsp)
	leaq (\size + 0x28)(%rsp), %rdi
	call whisky_nt_seh_callback_leave
	movq \size(%rsp), %rax
.endm

.macro WHISKY_SEH_RETURN_FRAME
	WHISKY_SEH_LEAVE_FRAME 0x20
	movq %rbp, %rsp
	popq %rbp
	RET
.endm

SYM_FUNC_START(whisky_seh_call_function_table_callback)
	movq %rdi, %r11
	movq %rsi, %rcx
	movq %rdx, %rdx
	WHISKY_SEH_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	pushq %rax
	pushq %r11
	ANNOTATE_UNRET_SAFE
	ret
1:
	WHISKY_SEH_RETURN_FRAME
SYM_FUNC_END(whisky_seh_call_function_table_callback)
STACK_FRAME_NON_STANDARD whisky_seh_call_function_table_callback

SYM_FUNC_START(whisky_seh_call_consolidation)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_SEH_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	pushq %rax
	pushq %r11
	ANNOTATE_UNRET_SAFE
	ret
1:
	WHISKY_SEH_RETURN_FRAME
	/* RAX is the consolidation routine's continuation address. */
SYM_FUNC_END(whisky_seh_call_consolidation)
STACK_FRAME_NON_STANDARD whisky_seh_call_consolidation

/* Preserve the original PE caller context across native unwind validation. */
SYM_FUNC_START(whisky_seh_RtlVirtualUnwind)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %r11
	movq %rsp, %r11
	pushq %rbp
	pushq %r12
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x610, %rsp
	movq %rsp, %r12
	movq %rax, 0x78(%r12)
	movq %rcx, 0x80(%r12)
	movq %rdx, 0x88(%r12)
	movq %rbx, 0x90(%r12)
	leaq 0x20(%rbp), %rax
	movq %rax, 0x98(%r12)
	movq 0x08(%rbp), %rax
	movq %rax, 0xa0(%r12)
	movq %rsi, 0xa8(%r12)
	movq %rdi, 0xb0(%r12)
	movq %r8, 0xb8(%r12)
	movq %r9, 0xc0(%r12)
	movq %r10, 0xc8(%r12)
	movq 0x10(%rbp), %rax
	movq %rax, 0xd0(%r12)
	movq 0x00(%rbp), %rax
	movq %rax, 0xd8(%r12)
	movq %r13, 0xe0(%r12)
	movq %r14, 0xe8(%r12)
	movq %r15, 0xf0(%r12)
	movq 0x18(%rbp), %rax
	movq %rax, 0xf8(%r12)
	pushfq
	popq %rax
	movq %rax, 0x44(%r12)
	movl $0x10000f, 0x30(%r12)
	movw %cs, %ax
	movw %ax, 0x38(%r12)
	movw %ds, %ax
	movw %ax, 0x3a(%r12)
	movw %es, %ax
	movw %ax, 0x3c(%r12)
	movw %fs, %ax
	movw %ax, 0x3e(%r12)
	movw %gs, %ax
	movw %ax, 0x40(%r12)
	movw %ss, %ax
	movw %ax, 0x42(%r12)
	stmxcsr 0x34(%r12)
	fxsave64 0x100(%r12)
	movl $0, 0x500(%r12)
	subq $0x30, %rsp
	movl %ecx, %edi
	movq %rdx, %rsi
	movq %r8, %rdx
	movq %r9, %rcx
	movq 0x40(%rbp), %r8
	movq 0x48(%rbp), %r9
	movq 0x50(%rbp), %rax
	movq %rax, 0x00(%rsp)
	movq 0x58(%rbp), %rax
	movq %rax, 0x08(%rsp)
	leaq 0x500(%r12), %rax
	movq %rax, 0x10(%rsp)
	call whisky_seh_RtlVirtualUnwindImpl
	addq $0x30, %rsp
	movl 0x500(%r12), %ecx
	testl %ecx, %ecx
	jz 1f
	movq %r12, %rdx
	subq $0x20, %rsp
	call whisky_seh_raise_status_context
	call whisky_nt_seh_exception_resume
	movq %r12, %rcx
	xorl %edx, %edx
	xorl %r8d, %r8d
	xorl %r9d, %r9d
	jmp whisky_seh_restore_context_asm
1:
	movq %rbp, %rsp
	popq %r12
	popq %rbp
	popq %r11
	RET
SYM_FUNC_END(whisky_seh_RtlVirtualUnwind)
STACK_FRAME_NON_STANDARD whisky_seh_RtlVirtualUnwind

	.macro whisky_unwind_frame
	pushq %r11
	pushq %rbp
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	movq %rsp, %rbp
	subq $0x550, %rsp
	movq %rbx, -0x08(%rbp)
	movq %rsi, -0x10(%rbp)
	movq %rdi, -0x18(%rbp)
	.endm

/* The two-argument import supplies only the ordinary x64 shadow area. */
SYM_FUNC_START(whisky_seh_local_unwind)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	whisky_unwind_frame
	xorl %r8d, %r8d
	xorl %r9d, %r9d
	movq $0, -0x20(%rbp)
	jmp .Lunwind_capture_caller
SYM_FUNC_END(whisky_seh_local_unwind)
STACK_FRAME_NON_STANDARD whisky_seh_local_unwind

/* Capture the public RtlUnwindEx caller state into its ContextRecord. */
SYM_FUNC_START(whisky_seh_RtlUnwindEx)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	whisky_unwind_frame
	movq 0x58(%rbp), %r12
	movabsq $0x5753485953454831, %rax
	cmpq %rax, %r13
	je 2f
	testq %r12, %r12
	jz 4f
	/* A supplied ContextRecord is the unwind starting state. */
	movq 0x60(%rbp), %rax
	andq $-16, %rsp
	subq $0x30, %rsp
	movq %r12, 0x20(%rsp)
	movq %rax, 0x28(%rsp)
	call whisky_seh_RtlUnwindExImpl
	ud2
4:
	movq 0x60(%rbp), %r11
	movq %r11, -0x20(%rbp)
.Lunwind_capture_caller:
	leaq -0x538(%rbp), %r12
	movq %rax, 0x78(%r12)
	movq %rcx, 0x80(%r12)
	movq %rdx, 0x88(%r12)
	movq %rbx, 0x90(%r12)
	leaq 0x38(%rbp), %rax
	movq %rax, 0x98(%r12)
	movq %rsi, 0xa8(%r12)
	movq %rdi, 0xb0(%r12)
	movq %r8, 0xb8(%r12)
	movq %r9, 0xc0(%r12)
	movq %r10, 0xc8(%r12)
	movq 0x20(%rbp), %rax
	movq %rax, 0xa0(%r12)
	movq 0x28(%rbp), %rax
	movq %rax, 0xd0(%r12)
	movq 0x18(%rbp), %rax
	movq %rax, 0xd8(%r12)
	movq 0x10(%rbp), %rax
	movq %rax, 0xe0(%r12)
	movq 0x08(%rbp), %rax
	movq %rax, 0xe8(%r12)
	movq 0x00(%rbp), %rax
	movq %rax, 0xf0(%r12)
	movq 0x30(%rbp), %rax
	movq %rax, 0xf8(%r12)
	pushfq
	popq %rax
	movq %rax, 0x44(%r12)
	movl $0x10000f, 0x30(%r12)
	movw %cs, %ax
	movw %ax, 0x38(%r12)
	movw %ds, %ax
	movw %ax, 0x3a(%r12)
	movw %es, %ax
	movw %ax, 0x3c(%r12)
	movw %fs, %ax
	movw %ax, 0x3e(%r12)
	movw %gs, %ax
	movw %ax, 0x40(%r12)
	movw %ss, %ax
	movw %ax, 0x42(%r12)
	stmxcsr 0x34(%r12)
	fxsave64 0x100(%r12)
	andq $-16, %rsp
	subq $0x40, %rsp
	movq %r12, 0x20(%rsp)
	movq -0x20(%rbp), %rax
	movq %rax, 0x28(%rsp)
	call whisky_seh_RtlUnwindExCapturedImpl
	ud2
2:
	andq $-16, %rsp
	subq $0x40, %rsp
	movq %r12, 0x20(%rsp)
	movq 0x60(%rbp), %rax
	movq %rax, 0x28(%rsp)
	movq %r14, 0x30(%rsp)
	call whisky_seh_RtlUnwindExCallbackImpl
	testb %al, %al
	jz 3f
	movq -0x08(%rbp), %rbx
	movq -0x10(%rbp), %rsi
	movq -0x18(%rbp), %rdi
	movq %rbp, %rsp
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbp
	popq %r11
	RET
3:
	ud2
SYM_FUNC_END(whisky_seh_RtlUnwindEx)
STACK_FRAME_NON_STANDARD whisky_seh_RtlUnwindEx

/* Capture the PE caller at the ExRaiseException call boundary. */
SYM_FUNC_START(whisky_seh_ExRaiseException)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %r11
	movq %rsp, %r11
	pushq %rbp
	pushq %r12
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x610, %rsp
	movq %rsp, %r12
	movq %rax, 0x78(%r12)
	movq %rcx, 0x80(%r12)
	movq %rdx, 0x88(%r12)
	movq %rbx, 0x90(%r12)
	leaq 0x20(%rbp), %rax
	movq %rax, 0x98(%r12)
	movq 0x08(%rbp), %rax
	movq %rax, 0xa0(%r12)
	movq %rsi, 0xa8(%r12)
	movq %rdi, 0xb0(%r12)
	movq %r8, 0xb8(%r12)
	movq %r9, 0xc0(%r12)
	movq %r10, 0xc8(%r12)
	movq 0x10(%rbp), %rax
	movq %rax, 0xd0(%r12)
	movq 0x00(%rbp), %rax
	movq %rax, 0xd8(%r12)
	movq %r13, 0xe0(%r12)
	movq %r14, 0xe8(%r12)
	movq %r15, 0xf0(%r12)
	movq 0x18(%rbp), %rax
	movq %rax, 0xf8(%r12)
	pushfq
	popq %rax
	movq %rax, 0x44(%r12)
	movl $0x10000f, 0x30(%r12)
	movw %cs, %ax
	movw %ax, 0x38(%r12)
	movw %ds, %ax
	movw %ax, 0x3a(%r12)
	movw %es, %ax
	movw %ax, 0x3c(%r12)
	movw %fs, %ax
	movw %ax, 0x3e(%r12)
	movw %gs, %ax
	movw %ax, 0x40(%r12)
	movw %ss, %ax
	movw %ax, 0x42(%r12)
	stmxcsr 0x34(%r12)
	fxsave64 0x100(%r12)
	movq 0x80(%r12), %rcx
	movq %r12, %rdx
	subq $0x20, %rsp
	call whisky_seh_ExRaiseExceptionImpl
	ud2
SYM_FUNC_END(whisky_seh_ExRaiseException)
STACK_FRAME_NON_STANDARD whisky_seh_ExRaiseException


/* Capture the original PE caller frame before any compiler prologue. */
SYM_FUNC_START(whisky_seh_RtlCaptureContext)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %r11
	movq %rsp, %r11
	pushq %rbp
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x600, %rsp
	movq %rax, 0x78(%rcx)
	movq %rcx, 0x80(%rcx)
	movq %rdx, 0x88(%rcx)
	movq %rbx, 0x90(%rcx)
	leaq 0x18(%rbp), %rax
	movq %rax, 0x98(%rcx)
	movq 0x00(%rbp), %rax
	movq %rax, 0xa0(%rcx)
	movq %rsi, 0xa8(%rcx)
	movq %rdi, 0xb0(%rcx)
	movq %r8, 0xb8(%rcx)
	movq %r9, 0xc0(%rcx)
	movq %r10, 0xc8(%rcx)
	movq 0x08(%rbp), %rax
	movq %rax, 0xd0(%rcx)
	movq %r12, 0xd8(%rcx)
	movq %r13, 0xe0(%rcx)
	movq %r14, 0xe8(%rcx)
	movq %r15, 0xf0(%rcx)
	movq 0x10(%rbp), %rax
	movq %rax, 0xf8(%rcx)
	pushfq
	popq %rax
	movq %rax, 0x44(%rcx)
	movl $0x10000f, 0x30(%rcx)
	movw %cs, %ax
	movw %ax, 0x38(%rcx)
	movw %ds, %ax
	movw %ax, 0x3a(%rcx)
	movw %es, %ax
	movw %ax, 0x3c(%rcx)
	movw %fs, %ax
	movw %ax, 0x3e(%rcx)
	movw %gs, %ax
	movw %ax, 0x40(%rcx)
	movw %ss, %ax
	movw %ax, 0x42(%rcx)
	stmxcsr 0x34(%rcx)
	fxsave64 0x100(%rcx)
	movq %rbp, %rsp
	popq %rbp
	popq %r11
	RET
SYM_FUNC_END(whisky_seh_RtlCaptureContext)
STACK_FRAME_NON_STANDARD whisky_seh_RtlCaptureContext

SYM_FUNC_START(whisky_seh_RtlCaptureStackBackTrace)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movq %rcx, 0x08(%rsp)
	movq %rdx, 0x10(%rsp)
	movq %r8, 0x18(%rsp)
	movq %r9, 0x20(%rsp)
	pushq %rbp
	movq %rsp, %rbp
	subq $0x500, %rsp
	leaq 0x30(%rsp), %rcx
	call whisky_seh_RtlCaptureContext
	leaq 0x30(%rsp), %rax
	leaq 0x10(%rbp), %rcx
	movq %rcx, 0x98(%rax)
	movq 0x00(%rbp), %rcx
	movq %rcx, 0xa0(%rax)
	movq 0x08(%rbp), %rcx
	movq %rcx, 0xf8(%rax)
	movq %rax, 0x20(%rsp)
	movq 0x10(%rbp), %rcx
	movq 0x18(%rbp), %rdx
	movq 0x20(%rbp), %r8
	movq 0x28(%rbp), %r9
	call whisky_seh_capture_stack_back_trace
	movq %rbp, %rsp
	popq %rbp
	RET
SYM_FUNC_END(whisky_seh_RtlCaptureStackBackTrace)
STACK_FRAME_NON_STANDARD whisky_seh_RtlCaptureStackBackTrace

SYM_FUNC_START(whisky_seh_restore_context_asm)
	pushq %rbp
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x20, %rsp
	movq %rcx, 0x00(%rsp)
	movq %rdx, 0x08(%rsp)
	movq %r8, 0x10(%rsp)
	movq %r9, 0x18(%rsp)
	call whisky_nt_seh_transfer_prepare
	movq 0x00(%rsp), %rcx
	movq 0x08(%rsp), %rdx
	movq 0x10(%rsp), %r8
	movq 0x18(%rsp), %r9
	movq %rbp, %rsp
	popq %rbp
	movq %rcx, %r11
	testq %rdx, %rdx
	jz 1f
	movq %rdx, %r10
	movl %r8d, %eax
	shrq $32, %r8
	movl %r8d, %edx
	xrstor64 (%r10)
	pushq %r11
	movq %r9, %rdi
	call kfree
	popq %r11
	movq %r11, %rcx
	jmp 2f
1:
	fxrstor64 0x100(%r11)
2:
	movq 0x98(%r11), %r10
	movq 0xf8(%r11), %rax
	subq $8, %r10
	movq %rax, (%r10)
	movq 0x44(%r11), %rax
	pushq %rax
	popfq
	movq 0x88(%r11), %rdx
	movq 0x90(%r11), %rbx
	movq 0xa0(%r11), %rbp
	movq 0xa8(%r11), %rsi
	movq 0xb0(%r11), %rdi
	movq 0xb8(%r11), %r8
	movq 0xc0(%r11), %r9
	/* Keep R11 as the context pointer until every target register is read. */
	movq 0xd8(%rcx), %r12
	movq 0xe0(%rcx), %r13
	movq 0xe8(%rcx), %r14
	movq 0xf0(%rcx), %r15
	movq 0x80(%r11), %rcx
	movq 0x98(%r11), %rsp
	leaq -8(%rsp), %rsp
	movq 0xc8(%r11), %r10
	movq 0x78(%r11), %rax
	movq 0xd0(%r11), %r11
	ANNOTATE_UNRET_SAFE
	ret
SYM_FUNC_END(whisky_seh_restore_context_asm)
STACK_FRAME_NON_STANDARD whisky_seh_restore_context_asm

SYM_FUNC_START(whisky_seh_ExRaiseStatus)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movq %rsp, %r11
	pushq %rbp
	movq %rsp, %rbp
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	andq $-16, %rsp
	subq $0x600, %rsp
	movq %rcx, %r10
	movq %rax, 0x78(%rsp)
	movq %r10, 0x80(%rsp)
	movq %rdx, 0x88(%rsp)
	movq %rbx, 0x90(%rsp)
	leaq 8(%r11), %rax
	movq %rax, 0x98(%rsp)
	movq 0(%rbp), %rax
	movq %rax, 0xa0(%rsp)
	movq %rsi, 0xa8(%rsp)
	movq %rdi, 0xb0(%rsp)
	movq %r8, 0xb8(%rsp)
	movq %r9, 0xc0(%rsp)
	movq %r10, 0xc8(%rsp)
	movq %r11, 0xd0(%rsp)
	movq %r12, 0xd8(%rsp)
	movq %r13, 0xe0(%rsp)
	movq %r14, 0xe8(%rsp)
	movq %r15, 0xf0(%rsp)
	movq (%r11), %rax
	movq %rax, 0xf8(%rsp)
	pushfq
	popq %rax
	movq %rax, 0x44(%rsp)
	movl $0x10000f, 0x30(%rsp)
	movw %cs, %ax
	movw %ax, 0x38(%rsp)
	movw %ds, %ax
	movw %ax, 0x3a(%rsp)
	movw %es, %ax
	movw %ax, 0x3c(%rsp)
	movw %fs, %ax
	movw %ax, 0x3e(%rsp)
	movw %gs, %ax
	movw %ax, 0x40(%rsp)
	movw %ss, %ax
	movw %ax, 0x42(%rsp)
	stmxcsr 0x34(%rsp)
	fxsave64 0x100(%rsp)
	movq %rsp, %r12
	movq %r12, %rdx
	movq %r10, %rcx
	call whisky_seh_raise_status_context
	movq %r12, %rcx
	xorl %edx, %edx
	xorl %r8d, %r8d
	xorl %r9d, %r9d
	jmp whisky_seh_restore_context_asm
SYM_FUNC_END(whisky_seh_ExRaiseStatus)
STACK_FRAME_NON_STANDARD whisky_seh_ExRaiseStatus

SYM_FUNC_START(whisky_seh_call_handler)
	pushq %r12
	pushq %r13
	pushq %r14
	movq %rdi, %r11
	movq %rcx, %r12
	movabsq $0x5753485953454831, %r13
	movq %r8, %r14
	movq %r8, %r9
	movq %rcx, %r8
	movq %rsi, %rcx
	/* RDX already contains the establisher frame. */
	WHISKY_SEH_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	pushq %rax
	pushq %r11
	ANNOTATE_UNRET_SAFE
	ret
1:
	WHISKY_SEH_LEAVE_FRAME 0x20
	movq %rbp, %rsp
	popq %rbp
	popq %r14
	popq %r13
	popq %r12
	RET
SYM_FUNC_END(whisky_seh_call_handler)
STACK_FRAME_NON_STANDARD whisky_seh_call_handler

SYM_FUNC_START(whisky_seh_call_scope_filter)
	movq %rdi, %r11
	movq %rsi, %rcx
	/* RDX contains EstablisherFrame. */
	WHISKY_SEH_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	pushq %rax
	pushq %r11
	ANNOTATE_UNRET_SAFE
	ret
1:
	WHISKY_SEH_RETURN_FRAME
SYM_FUNC_END(whisky_seh_call_scope_filter)
STACK_FRAME_NON_STANDARD whisky_seh_call_scope_filter

SYM_FUNC_START(whisky_seh_call_scope_termination)
	movq %rdi, %r11
	movq %rsi, %rcx
	/* RDX contains EstablisherFrame. */
	WHISKY_SEH_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	pushq %rax
	pushq %r11
	ANNOTATE_UNRET_SAFE
	ret
1:
	WHISKY_SEH_RETURN_FRAME
SYM_FUNC_END(whisky_seh_call_scope_termination)
STACK_FRAME_NON_STANDARD whisky_seh_call_scope_termination
