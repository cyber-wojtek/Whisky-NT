/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl seh_hardware_ud2
.globl seh_hardware_int3
.globl seh_hardware_divide
.globl seh_hardware_page_fault
.globl seh_hardware_gpf
.globl seh_hardware_single_step
.globl seh_hardware_overflow_vector
.globl seh_hardware_bounds_vector
.globl seh_hardware_xmm_divide
.globl seh_hardware_x87_divide
.globl seh_hardware_x87_wait
.globl seh_observed_x87_sw
.globl seh_no_endbr_scope_filter
.globl seh_no_endbr_scope_termination
.globl seh_no_endbr_filter_calls
.globl seh_no_endbr_termination_calls
.globl seh_no_endbr_termination_frame
.globl seh_observed_mxcsr
.globl seh_hardware_xmm6
.globl seh_hardware_fixture_end
.globl seh_hardware_xmm6_end
.globl seh_capture_rflags
.def seh_hardware_ud2; .scl 2; .type 32; .endef
seh_hardware_ud2:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	ud2
	movl $0x6f31d5a7, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_int3; .scl 2; .type 32; .endef
seh_hardware_int3:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	int3
	movl $0x6f31d5a8, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_divide; .scl 2; .type 32; .endef
seh_hardware_divide:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	xorl %ecx, %ecx
	movl $1, %eax
	divl %ecx
	movl $0x6f31d5a9, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_page_fault; .scl 2; .type 32; .endef
seh_hardware_page_fault:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	xorl %edx, %edx
	movl (%rdx), %eax
	movl $0x6f31d5aa, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_gpf; .scl 2; .type 32; .endef
seh_hardware_gpf:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movw $0xffff, %ax
	movw %ax, %ds
	movl $0x6f31d5ad, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_single_step; .scl 2; .type 32; .endef
seh_hardware_single_step:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushfq
	orq $0x100, (%rsp)
	popfq
	nop
	movl $0x6f31d5ab, %eax
	.byte 0xf3, 0xc3
.def seh_hardware_overflow_vector; .scl 2; .type 32; .endef
seh_hardware_overflow_vector:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	.byte 0xcd, 0x04
	movl $0x6f31d5ae, %eax
	.byte 0xf3, 0xc3
.def seh_hardware_bounds_vector; .scl 2; .type 32; .endef
seh_hardware_bounds_vector:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	.byte 0xcd, 0x05
	movl $0x6f31d5af, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_xmm_divide; .scl 2; .type 32; .endef
seh_hardware_xmm_divide:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movl $0x1f80, %eax
	movl %eax, seh_saved_mxcsr(%rip)
	movl $0x1d80, %eax
	movl %eax, seh_unmasked_mxcsr(%rip)
	ldmxcsr seh_unmasked_mxcsr(%rip)
	movl $0x3f800000, %eax
	movd %eax, %xmm0
	xorps %xmm1, %xmm1
	.byte 0xf3, 0x0f, 0x5e, 0xc1
	stmxcsr seh_observed_mxcsr(%rip)
	ldmxcsr seh_saved_mxcsr(%rip)
	movl $0x6f31d5b0, %eax
	.byte 0xf3, 0xc3

.def seh_hardware_x87_divide; .scl 2; .type 32; .endef
seh_hardware_x87_divide:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	fnstcw seh_saved_x87_cw(%rip)
	movzwl seh_saved_x87_cw(%rip), %eax
	andl $~4, %eax
	movw %ax, seh_unmasked_x87_cw(%rip)
	fldcw seh_unmasked_x87_cw(%rip)
	fld1
	fldz
	fdivrp %st, %st(1)
	fnstsw seh_observed_x87_sw(%rip)
seh_hardware_x87_wait:
	fwait
	fstp %st(0)
	fldcw seh_saved_x87_cw(%rip)
	movl $0x6f31d5b1, %eax
	.byte 0xf3, 0xc3

.def seh_no_endbr_scope_filter; .scl 2; .type 32; .endef
seh_no_endbr_scope_filter:
	incl seh_no_endbr_filter_calls(%rip)
	xorl %eax, %eax
	ret

.def seh_no_endbr_scope_termination; .scl 2; .type 32; .endef
seh_no_endbr_scope_termination:
	incl seh_no_endbr_termination_calls(%rip)
	movq %rdx, seh_no_endbr_termination_frame(%rip)
	ret

seh_hardware_fixture_end:

.data
.align 4
seh_saved_mxcsr:
	.long 0
seh_unmasked_mxcsr:
	.long 0
seh_observed_mxcsr:
	.long 0
seh_saved_x87_cw:
	.word 0
seh_unmasked_x87_cw:
	.word 0
seh_observed_x87_sw:
	.word 0
.align 4
seh_no_endbr_filter_calls:
	.long 0
seh_no_endbr_termination_calls:
	.long 0
.align 8
seh_no_endbr_termination_frame:
	.quad 0
.text

.def seh_hardware_xmm6; .scl 2; .type 32; .endef
seh_hardware_xmm6:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $0x48, %rsp
	vmovdqu %ymm6, 0x20(%rsp)
	movq %rcx, %r11
	vmovdqu .Lseh_ymm6_initial(%rip), %ymm6
	ud2
	vmovdqu %ymm6, (%r11)
	movl $0x6f31d5ac, %eax
	vmovdqu 0x20(%rsp), %ymm6
	addq $0x48, %rsp
	.byte 0xf3, 0xc3
seh_hardware_xmm6_end:

.def seh_capture_rflags; .scl 2; .type 32; .endef
seh_capture_rflags:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushfq
	popq %rax
	.byte 0xf3, 0xc3

.section .rdata,"dr"
.p2align 5
.Lseh_ymm6_initial:
	.quad 0x1122334455667788
	.quad 0x99aabbccddeeff00
	.quad 0x0102030405060708
	.quad 0x1112131415161718

.section .text,"xr"
.globl seh_epilogue_fixture
.globl seh_epilogue_return
.globl seh_epilogue_end
.def seh_epilogue_fixture; .scl 2; .type 32; .endef
seh_epilogue_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %rbx
	subq $0x20, %rsp
	nop
seh_epilogue_return:
	addq $0x20, %rsp
	popq %rbx
	.byte 0xf3, 0xc3
seh_epilogue_end:

.globl seh_v2_epilogue_fixture
.globl seh_v2_epilogue_start
.globl seh_v2_epilogue_end
.def seh_v2_epilogue_fixture; .scl 2; .type 32; .endef
seh_v2_epilogue_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $8, %rsp
	movq %rsp, seh_v2_epilogue_rsp(%rip)
	movq 8(%rsp), %rax
	movq %rax, seh_v2_epilogue_return(%rip)
seh_v2_epilogue_start:
	addq $8, %rsp
	retq
seh_v2_epilogue_end:

.globl seh_extended_restore_fixture
.globl seh_extended_restore_resume
.def seh_extended_restore_fixture; .scl 2; .type 32; .endef
seh_extended_restore_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movq %rcx, %r10
	movq %rdx, %r11
	movq %rsp, %rax
	movq %rax, 0x78(%r10)
	movq %rbx, 0x90(%r10)
	movq %rbp, 0xa0(%r10)
	movq %rsi, 0xa8(%r10)
	movq %rdi, 0xb0(%r10)
	movq %r12, 0xd8(%r10)
	movq %r13, 0xe0(%r10)
	movq %r14, 0xe8(%r10)
	movq %r15, 0xf0(%r10)
	leaq seh_extended_resume_stack(%rip), %rax
	movq %rax, 0x98(%r10)
	leaq seh_extended_restore_resume(%rip), %rax
	movq %rax, 0xf8(%r10)
	testl %r8d, %r8d
	je 1f
	vmovdqu seh_xstate_poison(%rip), %ymm6
1:
	subq $0x28, %rsp
	movq %r10, %rcx
	xorl %edx, %edx
	callq *%r11
	ud2
seh_extended_restore_resume:
	vmovdqu %ymm6, seh_xstate_observed(%rip)
	movq %rax, %rsp
	xorl %eax, %eax
	retq

.globl seh_longjump_context_fixture
.def seh_longjump_context_fixture; .scl 2; .type 32; .endef
seh_longjump_context_fixture:
	.seh_proc seh_longjump_context_fixture
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %r14
	.seh_pushreg %r14
	pushq %r15
	.seh_pushreg %r15
	pushq %r12
	.seh_pushreg %r12
	pushq %rbp
	.seh_pushreg %rbp
	pushq %r13
	.seh_pushreg %r13
	pushq %rbx
	.seh_pushreg %rbx
	pushq %rsi
	.seh_pushreg %rsi
	pushq %rdi
	.seh_pushreg %rdi
	subq $0x28, %rsp
	.seh_stackalloc 0x28
	.seh_endprologue
	movq %r9, %r13
	movq %r9, seh_longjump_observed(%rip)
	movabsq $0x5566778899aabbcc, %rax
	movq %rax, 0xc8(%rcx)
	movq %rsp, seh_longjump_buffer+0x10(%rip)
	leaq seh_longjump_resume(%rip), %rax
	movq %rax, seh_longjump_buffer+0x50(%rip)
	movabsq $0x1122334455667788, %rax
	movq %rax, seh_longjump_buffer+0x08(%rip)
	movabsq $0x2233445566778899, %rax
	movq %rax, seh_longjump_buffer+0x18(%rip)
	movabsq $0x33445566778899aa, %rax
	movq %rax, seh_longjump_buffer+0x20(%rip)
	movabsq $0x445566778899aabb, %rax
	movq %rax, seh_longjump_buffer+0x28(%rip)
	movq %r9, seh_longjump_buffer+0x38(%rip)
	movabsq $0x66778899aabbccdd, %rax
	movq %rax, seh_longjump_buffer+0x40(%rip)
	movabsq $0x778899aabbccddee, %rax
	movq %rax, seh_longjump_buffer+0x48(%rip)
	movl $0x1f80, seh_longjump_buffer+0x58(%rip)
	vmovdqu seh_longjump_xmm(%rip), %xmm0
	vmovdqu %xmm0, seh_longjump_buffer+0x60(%rip)
	vmovdqu seh_longjump_xmm+16(%rip), %xmm0
	vmovdqu %xmm0, seh_longjump_buffer+0x70(%rip)
	movq %r8, %r11
	callq *%r11
	ud2
seh_longjump_resume:
	movq %rbx, 0x00(%r13)
	movq %rsp, 0x08(%r13)
	movq %rbp, 0x10(%r13)
	movq %rsi, 0x18(%r13)
	movq %rdi, 0x20(%r13)
	movq %r12, 0x28(%r13)
	movq %r14, 0x30(%r13)
	movq %r15, 0x38(%r13)
	movq %r10, 0x40(%r13)
	vmovdqu %xmm6, 0x48(%r13)
	movq $0x5a5a5a5a, %rax
	addq $0x28, %rsp
	popq %rdi
	popq %rsi
	popq %rbx
	popq %r13
	popq %rbp
	popq %r12
	popq %r15
	popq %r14
	retq
	.seh_endproc

.globl seh_consolidate_context_fixture
.globl seh_consolidate_resume
.def seh_consolidate_context_fixture; .scl 2; .type 32; .endef
seh_consolidate_context_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	pushq %r12
	pushq %rbp
	pushq %r13
	pushq %rbx
	pushq %rsi
	pushq %rdi
	subq $0x28, %rsp
	movq %rsp, seh_consolidate_entry_rsp(%rip)
	movq %rsp, 0x98(%rcx)
	movq %rbx, 0x90(%rcx)
	movq %rbp, 0xa0(%rcx)
	movq %rsi, 0xa8(%rcx)
	movq %rdi, 0xb0(%rcx)
	movq %r12, 0xd8(%rcx)
	movq %r9, 0xe0(%rcx)
	movq %r14, 0xe8(%rcx)
	movq %r15, 0xf0(%rcx)
	leaq seh_consolidate_resume(%rip), %rax
	movq %rax, 0xf8(%rcx)
	movabsq $0x13579bdf2468ace0, %rax
	movq %rax, 0xc8(%rcx)
	movq %r8, %r11
	callq *%r11
	ud2
seh_consolidate_resume:
	movq %r10, 0x00(%r13)
	movq %rsp, 0x08(%r13)
	movq %rax, 0x10(%r13)
	addq $0x28, %rsp
	popq %rdi
	popq %rsi
	popq %rbx
	popq %r13
	popq %rbp
	popq %r12
	xorl %eax, %eax
	retq

.section .text,"xr"
.globl seh_compiler_scope_run
.def seh_compiler_scope_run; .scl 2; .type 32; .endef
seh_compiler_scope_run:
	.seh_proc seh_compiler_scope_run
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movq %rsp, seh_compiler_scope_entry_rsp(%rip)
	subq $40, %rsp
	.seh_stackalloc 40
	.seh_endprologue
seh_compiler_scope_try_begin:
	movabsq $0x13579bdf2468ace0, %r10
	ud2
seh_compiler_scope_try_end:
	movl $0xc0030001, %eax
	addq $40, %rsp
	.byte 0xf3, 0xc3
seh_compiler_scope_recovery:
	movq %rsp, seh_compiler_scope_resume_rsp(%rip)
	movq seh_compiler_scope_expected_rsp(%rip), %r11
	cmpq %r11, %rsp
	jne seh_compiler_scope_bad_stack
	movl $0x6f31d5ac, %eax
	addq $40, %rsp
	.byte 0xf3, 0xc3
seh_compiler_scope_bad_stack:
	movl $0xc003006a, %eax
	movq seh_compiler_scope_entry_rsp(%rip), %rsp
	.byte 0xf3, 0xc3
	.seh_startepilogue
	.seh_endepilogue
	.seh_handler __C_specific_handler, @except
	.seh_handlerdata
	.long 1
	.rva seh_compiler_scope_try_begin
	.rva seh_compiler_scope_try_end
	.rva seh_compiler_scope_filter
	.rva seh_compiler_scope_recovery
	.text
	.seh_endproc

.globl seh_compiler_scope_filter
.def seh_compiler_scope_filter; .scl 2; .type 32; .endef
seh_compiler_scope_filter:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	jmp whisky_seh_scope_filter_test

.globl seh_compiler_scope_entry_rsp
.globl seh_compiler_scope_expected_rsp
.globl seh_compiler_scope_resume_rsp
.data
.p2align 3
seh_compiler_scope_entry_rsp:
	.quad 0
seh_compiler_scope_expected_rsp:
	.quad 0
seh_compiler_scope_resume_rsp:
	.quad 0
.globl seh_v2_epilogue_rsp
seh_v2_epilogue_rsp:
	.quad 0
.globl seh_v2_epilogue_return
seh_v2_epilogue_return:
	.quad 0
.globl seh_xstate_poison
.p2align 5
seh_xstate_poison:
	.byte 0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7
	.byte 0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf
	.byte 0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7
	.byte 0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf
.globl seh_xstate_observed
seh_xstate_observed:
	.zero 32

.globl seh_longjump_buffer
.p2align 3
seh_longjump_buffer:
	.zero 0x100
.globl seh_longjump_observed
seh_longjump_observed:
	.quad 0
.globl seh_consolidate_entry_rsp
seh_consolidate_entry_rsp:
	.quad 0
.globl seh_longjump_xmm
.p2align 4
seh_longjump_xmm:
	.byte 0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67
	.byte 0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f
	.byte 0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77
	.byte 0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f
.globl seh_longjump_xmm_end
seh_longjump_xmm_end:
.globl seh_extended_resume_stack
.p2align 3
seh_extended_resume_stack:
	.quad seh_extended_restore_resume
	.quad 0
