/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl seh_raise_fixture
.globl seh_raise_fixture_end
.globl seh_raise_recovery
.def seh_raise_fixture; .scl 2; .type 32; .endef
seh_raise_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $0x28, %rsp
	movq %rsp, seh_raise_expected_rsp(%rip)
	movq %rbp, seh_raise_expected_rbp(%rip)
	movl $0x210, %ecx
	movabsq $0xffffffffffffffff, %rdx
	movl $0x52414953, %r8d
	callq *__imp_ExAllocatePoolWithTag(%rip)
seh_raise_recovery:
	movq %rax, seh_raise_result(%rip)
	movq %rsp, seh_raise_observed_rsp(%rip)
	movq %rbp, seh_raise_observed_rbp(%rip)
	addq $0x28, %rsp
	retq
seh_raise_fixture_end:

.data
.p2align 3
.globl seh_raise_result
seh_raise_result:
	.quad 0
.globl seh_raise_expected_rsp
seh_raise_expected_rsp:
	.quad 0
.globl seh_raise_expected_rbp
seh_raise_expected_rbp:
	.quad 0
.globl seh_raise_observed_rsp
seh_raise_observed_rsp:
	.quad 0
.globl seh_raise_observed_rbp
seh_raise_observed_rbp:
	.quad 0
