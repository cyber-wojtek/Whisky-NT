/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl seh_restore_context_fixture
.def seh_restore_context_fixture; .scl 2; .type 32; .endef
seh_restore_context_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %r12
	pushq %rbp
	movq %rsp, %rbp
	subq $0x28, %rsp
	movq %r9, %r12
	movq %r12, 0xd8(%rcx)
	movq %rsp, 0x98(%rcx)
	leaq 1f(%rip), %rax
	movq %rax, 0xf8(%rcx)
	movabsq $0x76543210abcdef01, %rax
	movq %rax, 0x78(%rcx)
	movabsq $0x13579bdf2468ace0, %rax
	movq %rax, 0xc8(%rcx)
	movq $0x203, 0x44(%rcx)
	movabsq $0x7776757473727170, %rax
	movq %rax, 0x200(%rcx)
	movabsq $0x7f7e7d7c7b7a7978, %rax
	movq %rax, 0x208(%rcx)
	movabsq $0x7776757473727170, %rax
	movq %rax, 0x290(%rcx)
	movabsq $0x7f7e7d7c7b7a7978, %rax
	movq %rax, 0x298(%rcx)
	movl $0x1f80, 0x118(%rcx)
	movl $0x1f80, 0x34(%rcx)
	movw $0x037f, 0x100(%rcx)
	movw $0x33, 0x38(%rcx)
	movw $0x2b, 0x3a(%rcx)
	movw $0x2b, 0x3c(%rcx)
	movw $0x63, 0x3e(%rcx)
	movw $0x53, 0x40(%rcx)
	movw $0x2b, 0x42(%rcx)
	movq %r8, %r11
	xorl %edx, %edx
	call *%r11
	ud2
1:
	movq %r12, %rcx
	movq %rax, 0x00(%r12)
	movq %r10, 0x48(%r12)
	pushfq
	popq 0x08(%r12)
	movdqu %xmm6, 0x10(%r12)
	movdqu %xmm15, 0x20(%r12)
	stmxcsr 0x30(%r12)
	fnstcw 0x34(%r12)
	movw 0x38(%rcx), %ax
	movw %ax, 0x36(%r12)
	movw 0x3a(%rcx), %ax
	movw %ax, 0x38(%r12)
	movw 0x3c(%rcx), %ax
	movw %ax, 0x3a(%r12)
	movw 0x3e(%rcx), %ax
	movw %ax, 0x3c(%r12)
	movw 0x40(%rcx), %ax
	movw %ax, 0x3e(%r12)
	movw 0x42(%rcx), %ax
	movw %ax, 0x40(%r12)
	movl $1, %eax
	addq $0x28, %rsp
	popq %rbp
	popq %r12
	retq

.globl seh_unwind_null_leaf
.globl seh_unwind_null_leaf_end
seh_unwind_null_leaf:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
seh_unwind_null_leaf_end:
	retq

.globl seh_call_unwind_null_record_target
.globl seh_call_unwind_null_start
.globl seh_call_unwind_null_end
.globl seh_unwind_null_continuation
.globl seh_unwind_null_recovery
.seh_proc seh_call_unwind_null_record_target
seh_call_unwind_null_record_target:
seh_call_unwind_null_start:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $0x38, %rsp
	movq %rsp, seh_unwind_null_expected_rsp(%rip)
	movq %rcx, 0x30(%rsp)
	movq %rcx, %rax
	movq %rax, %rcx
	callq *__imp_RtlCaptureContext(%rip)
	movq 0x30(%rsp), %rax
	leaq seh_unwind_null_continuation(%rip), %rdx
	movq %rdx, 0xf8(%rax)
	movq %rsp, %rcx
	movq 0x30(%rsp), %rax
	movq %rax, 0x20(%rsp)
	movq $0, 0x28(%rsp)
	.seh_stackalloc 0x38
	.seh_endprologue
	leaq seh_unwind_null_recovery(%rip), %rdx
	xorl %r8d, %r8d
	movabsq $0x6f31d5b4, %r9
	callq *__imp_RtlUnwindEx(%rip)
.globl seh_unwind_null_continuation
seh_unwind_null_continuation:
	ud2
seh_unwind_null_recovery:
	movq seh_unwind_null_expected_rsp(%rip), %rsp
	addq $0x38, %rsp
	retq
seh_call_unwind_null_end:
.seh_endproc

.data
.p2align 3
.globl seh_exraise_expected_address
seh_exraise_expected_address:
	.quad 0
.globl seh_unwind_null_expected_rsp
seh_unwind_null_expected_rsp:
	.quad 0
.text

.globl seh_call_ex_raise_exception
.seh_proc seh_call_ex_raise_exception
seh_call_ex_raise_exception:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
.seh_endprologue
	leaq 1f(%rip), %rax
	movq %rax, seh_exraise_expected_address(%rip)
	callq *__imp_ExRaiseException(%rip)
1:
	retq
.seh_endproc
