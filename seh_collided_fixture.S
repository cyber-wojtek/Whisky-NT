/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl seh_collided_unwind_fixture
.globl seh_collided_outer_resume
.globl seh_collided_outer_rsp
.def seh_collided_unwind_fixture; .scl 2; .type 32; .endef
.seh_proc seh_collided_unwind_fixture
seh_collided_unwind_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $0x68, %rsp
	.seh_stackalloc 0x68
	.seh_endprologue
	movq %rsp, seh_collided_outer_rsp(%rip)
	movq %rcx, 0x30(%rsp)
	movq %rdx, 0x38(%rsp)
	movq %r8, 0x40(%rsp)
	movq %r9, 0x48(%rsp)
	movq %rsp, %rcx
	leaq seh_collided_outer_resume(%rip), %rdx
	movq 0x30(%rsp), %r8
	movq 0x38(%rsp), %r9
	movq 0x40(%rsp), %rax
	movq %rax, 0x20(%rsp)
	movq 0x48(%rsp), %rax
	movq %rax, 0x28(%rsp)
	call seh_collided_unwind_inner
	ud2
.globl seh_collided_outer_resume
seh_collided_outer_resume:
	addq $0x68, %rsp
	retq
.seh_endproc

.globl seh_collided_unwind_inner
.def seh_collided_unwind_inner; .scl 2; .type 32; .endef
.seh_proc seh_collided_unwind_inner
seh_collided_unwind_inner:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $0x68, %rsp
	.seh_stackalloc 0x68
	.seh_endprologue
	movq %rcx, 0x30(%rsp)
	movq %rdx, 0x38(%rsp)
	movq %r8, 0x40(%rsp)
	movq %r9, 0x48(%rsp)
	movq 0x90(%rsp), %rax
	movq %rax, 0x50(%rsp)
	movq 0x98(%rsp), %rax
	movq %rax, 0x58(%rsp)
	movq 0x50(%rsp), %rcx
	callq *__imp_RtlCaptureContext(%rip)
	movq 0x50(%rsp), %rax
	leaq seh_collided_unwind_continue(%rip), %rdx
	movq %rdx, 0xf8(%rax)
	movq 0x30(%rsp), %rcx
	movq 0x38(%rsp), %rdx
	movq 0x40(%rsp), %r8
	movq 0x48(%rsp), %r9
	movq 0x50(%rsp), %rax
	movq %rax, 0x20(%rsp)
	movq 0x58(%rsp), %rax
	movq %rax, 0x28(%rsp)
	callq *__imp_RtlUnwindEx(%rip)
	.globl seh_collided_unwind_continue
seh_collided_unwind_continue:
	ud2
	.seh_handler seh_collided_unwind_handler, @unwind
.seh_endproc

.globl seh_collided_unwind_leaf
.globl seh_collided_unwind_leaf_end
seh_collided_unwind_leaf:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
seh_collided_unwind_leaf_end:
	retq

.data
.p2align 3
.globl seh_collided_outer_rsp
seh_collided_outer_rsp:
	.quad 0
