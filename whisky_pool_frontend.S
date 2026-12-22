/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <asm/linkage.h>
#include <asm/nospec-branch.h>

.text

/* The raise-capable import must retain the PE call frame across host C code. */
SYM_FUNC_START(whisky_nt_ExAllocatePoolWithTag)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	testl $0x200, %ecx
	jnz 1f
	jmp whisky_nt_ExAllocatePoolWithTag_normal
1:
	movq %rsp, %r11
	pushq %rbp
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x600, %rsp
	movq %rax, 0x78(%rsp)
	movq %rcx, 0x80(%rsp)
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
	movq %rsp, %r9
	call whisky_nt_ExAllocatePoolWithTag_raise
	movq %rax, %r10
	movq %rbp, %rsp
	popq %rbp
	movq %r10, %rax
	ANNOTATE_UNRET_SAFE
	RET
SYM_FUNC_END(whisky_nt_ExAllocatePoolWithTag)
STACK_FRAME_NON_STANDARD whisky_nt_ExAllocatePoolWithTag

/* Capture a complete NT context so allocation failure can raise into the
 * importing PE caller with the original Windows register and xstate image. */
SYM_FUNC_START(whisky_nt_ExAllocatePoolWithTagPriority)
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movq %rsp, %r11
	pushq %rbp
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x600, %rsp
	movq %rax, 0x78(%rsp)
	movq %rcx, 0x80(%rsp)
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
	movq %rsp, %r10
	subq $0x30, %rsp
	movq 0x80(%r10), %rcx
	movq 0x88(%r10), %rdx
	movq 0xb8(%r10), %r8
	movq %r10, %r9
	movq 0xc0(%r10), %rax
	movq %rax, 0x20(%rsp)
	call whisky_nt_ExAllocatePoolWithTagPriority_impl
	movq %rbp, %rsp
	popq %rbp
	ANNOTATE_UNRET_SAFE
	RET
SYM_FUNC_END(whisky_nt_ExAllocatePoolWithTagPriority)
STACK_FRAME_NON_STANDARD whisky_nt_ExAllocatePoolWithTagPriority
