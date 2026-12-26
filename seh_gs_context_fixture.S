/* SPDX-License-Identifier: GPL-2.0 */
.text
/* Clang's saved-selector dispatch with a signed offset and a distinct
 * destination register. Check both original operands and arithmetic flags. */
.globl seh_switch_spilled_fixture
.def seh_switch_spilled_fixture; .scl 2; .type 32; .endef
.seh_proc seh_switch_spilled_fixture
seh_switch_spilled_fixture:
    .byte 0xf3, 0x0f, 0x1e, 0xfa
    subq $0x38, %rsp
    .seh_stackalloc 0x38
    .seh_endprologue
    movl %ecx, %edx
    movq $0x13572468, 0x20(%rsp)
    leaq .Lswitch_spilled_case(%rip), %r8
    leaq .Lswitch_spilled_table(%rip), %r9
    subq %r9, %r8
    movq %r8, 0x10(%rsp)
    addq %r9, %r8
    pushfq
    popq %r11
    movq %r11, 0x18(%rsp)
    movl %edx, %eax
    movl %eax, %ecx
    movq %rcx, (%rsp)
    subl $3, %eax
    ja .Lswitch_spilled_default
    movq (%rsp), %rcx
    leaq .Lswitch_spilled_table(%rip), %rax
    movslq (%rax,%rcx,4), %rcx
    addq %rcx, %rax
    jmpq *%rax
.Lswitch_spilled_case:
    pushfq
    popq %r10
    xorq 0x18(%rsp), %r10
    testq $0x8d5, %r10
    jnz .Lswitch_spilled_fail
    cmpq %r8, %rax
    jne .Lswitch_spilled_fail
    cmpq 0x10(%rsp), %rcx
    jne .Lswitch_spilled_fail
    cmpl %edx, (%rsp)
    jne .Lswitch_spilled_fail
    cmpq $0x13572468, 0x20(%rsp)
    jne .Lswitch_spilled_fail
.Lswitch_spilled_default:
    xorl %eax, %eax
    addq $0x38, %rsp
    retq
.Lswitch_spilled_fail:
    movl $1, %eax
    addq $0x38, %rsp
    retq
.seh_endproc
.section .rdata,"dr"
.p2align 2
.Lswitch_spilled_table:
    .long .Lswitch_spilled_case - .Lswitch_spilled_table
    .long .Lswitch_spilled_case - .Lswitch_spilled_table
    .long .Lswitch_spilled_case - .Lswitch_spilled_table
    .long .Lswitch_spilled_case - .Lswitch_spilled_table
.text
/* The range check and table use distinct registers copied before a distant
 * branch, as in MSVC's WDF PnP dispatcher. Every case checks restoration of
 * the original internal-label address, the selector and the stack canary. */
.globl seh_switch_copy_fixture
.def seh_switch_copy_fixture; .scl 2; .type 32; .endef
seh_switch_copy_fixture:
    .byte 0xf3, 0x0f, 0x1e, 0xfa
    subq $0x38, %rsp
    movq $0x13572468, 0x20(%rsp)
    movzbl %cl, %r11d
    movl %r11d, %ecx
    cmpl $1, %r11d
    jb .Lswitch_copy_check
    cmpl $3, %ecx
    jae .Lswitch_copy_check
    jmp .Lswitch_copy_check
.Lswitch_copy_parent_end:
    .space 96, 0xcc
.Lswitch_copy_check:
    cmpl $3, %ecx
    ja .Lswitch_copy_default
    leaq __ImageBase(%rip), %r9
    movl .Lswitch_copy_table@IMGREL(%r9,%r11,4), %r8d
    addq %r9, %r8
    jmpq *%r8
.Lswitch_copy_case0:
    leaq .Lswitch_copy_case0(%rip), %rax
    jmp .Lswitch_copy_verify
.Lswitch_copy_case1:
    leaq .Lswitch_copy_case1(%rip), %rax
    jmp .Lswitch_copy_verify
.Lswitch_copy_case2:
    leaq .Lswitch_copy_case2(%rip), %rax
    jmp .Lswitch_copy_verify
.Lswitch_copy_case3:
    leaq .Lswitch_copy_case3(%rip), %rax
.Lswitch_copy_verify:
    cmpq %rax, %r8
    jne .Lswitch_copy_fail
    cmpl %ecx, %r11d
    jne .Lswitch_copy_fail
    cmpq $0x13572468, 0x20(%rsp)
    jne .Lswitch_copy_fail
.Lswitch_copy_default:
    xorl %eax, %eax
    addq $0x38, %rsp
    retq
.Lswitch_copy_fail:
    movl $1, %eax
    addq $0x38, %rsp
    retq
.Lswitch_copy_end:
.section .pdata,"dr"
    .rva seh_switch_copy_fixture
    .rva .Lswitch_copy_parent_end
    .rva .Lswitch_copy_unwind
    .rva .Lswitch_copy_check
    .rva .Lswitch_copy_end
    .rva .Lswitch_copy_chained_unwind
.section .xdata,"dr"
.p2align 2
.Lswitch_copy_unwind:
    .byte 1, 8, 1, 0
    .byte 8, 0x62
    .short 0
.Lswitch_copy_chained_unwind:
    .byte 0x21, 0, 0, 0
    .rva seh_switch_copy_fixture
    .rva .Lswitch_copy_parent_end
    .rva .Lswitch_copy_unwind
.section .rdata,"dr"
.p2align 2
.Lswitch_copy_table:
    .rva .Lswitch_copy_case0
    .rva .Lswitch_copy_case1
    .rva .Lswitch_copy_case2
    .rva .Lswitch_copy_case3
.text
/* A copy on only one incoming path does not prove selector equivalence.
 * This function is inspected but never dispatched with unchecked inputs. */
.globl seh_switch_divergent_fixture
.def seh_switch_divergent_fixture; .scl 2; .type 32; .endef
.seh_proc seh_switch_divergent_fixture
seh_switch_divergent_fixture:
    .byte 0xf3, 0x0f, 0x1e, 0xfa
    .seh_endprologue
    movzbl %cl, %r11d
    testl %edx, %edx
    jz .Lswitch_divergent_copy
    movl %edx, %ecx
    jmp .Lswitch_divergent_check
.Lswitch_divergent_copy:
    movl %r11d, %ecx
    jmp .Lswitch_divergent_check
    .space 96, 0xcc
.Lswitch_divergent_check:
    cmpl $3, %ecx
    ja .Lswitch_divergent_return
    leaq __ImageBase(%rip), %r9
    movl seh_switch_divergent_table@IMGREL(%r9,%r11,4), %r8d
    addq %r9, %r8
    jmpq *%r8
.globl seh_switch_divergent_case
seh_switch_divergent_case:
.Lswitch_divergent_return:
    retq
.seh_endproc
.section .rdata,"dr"
.p2align 2
.globl seh_switch_divergent_table
seh_switch_divergent_table:
    .rva seh_switch_divergent_case
    .rva seh_switch_divergent_case
    .rva seh_switch_divergent_case
    .rva seh_switch_divergent_case
.text
.globl seh_gs_vector_prefix_fixture
.def seh_gs_vector_prefix_fixture; .scl 2; .type 32; .endef
seh_gs_vector_prefix_fixture:
    leaq .Lseh_gs_vector_stream(%rip), %rcx
    xorl %eax, %eax
    cmpb $0x65, 2(%rcx)
    sete %al
    cmpb $WHISKY_SEH_GS_PREFIX, 8(%rcx)
    sete %dl
    cmpb $0x64, 8(%rcx)
    sete %r8b
    orb %r8b, %dl
    andb %dl, %al
    retq
.Lseh_gs_vector_stream:
    /* VPXOR's VEX payload contains 0x65. VZEROUPPER must fall through
     * to the GS load even though its opcode is also used by legacy JA. */
    .byte 0xc4, 0xe1, 0x65, 0xef, 0xc0
    vzeroupper
    movq %gs:0x18, %rax
    retq

.globl seh_gs_indexed_fixture
.def seh_gs_indexed_fixture; .scl 2; .type 32; .endef
.seh_proc seh_gs_indexed_fixture
seh_gs_indexed_fixture:
    pushq %r12
    .seh_pushreg %r12
    .seh_endprologue
    movq $-0x170, %r12
    movq %gs:0x188(,%r12), %rcx
    movq %gs:0x18, %rdx
    xorl %eax, %eax
    cmpq %rcx, %rdx
    sete %al
    popq %r12
    retq
.seh_endproc

.globl seh_gs_context_fixture
.def seh_gs_context_fixture; .scl 2; .type 32; .endef
.seh_proc seh_gs_context_fixture
seh_gs_context_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	subq $0x60, %rsp
	.seh_stackalloc 0x60
	.seh_endprologue
	rdtsc
	shlq $32, %rdx
	orq %rdx, %rax
	movq %rax, 0x18(%rsp)
.Lseh_timer_window:
	pause
	rdtsc
	shlq $32, %rdx
	orq %rdx, %rax
	subq 0x18(%rsp), %rax
	cmpq $100000000, %rax
	jb .Lseh_timer_window
	sgdt 0x40(%rsp)
	sidt 0x4a(%rsp)
	str 0x54(%rsp)
	sldt 0x56(%rsp)
	movq %gs:0x188, %rax
	movq %gs:0x20, %rdx
	movq 8(%rdx), %r8
	movl $0x188, %ecx
	movq %gs:(%rcx), %r9
	movl %gs:0x180, %r10d
	movl %r10d, 0x20(%rsp)
	stmxcsr 0x34(%rsp)
	.byte 0x65, 0x0f, 0xae, 0x14, 0x25, 0x80, 0x01, 0x00, 0x00
	stmxcsr 0x34(%rsp)
	cmpl $0x1f80, 0x34(%rsp)
	setne %dl
	movzbl %dl, %ecx
	shll $12, %ecx
	orl %ecx, 0x24(%rsp)
	movl %gs:0x1a4, %r10d
	movzbl %gs:0x250, %r11d
	movzbl %gs:0x251, %ecx
	movl %r10d, 0x28(%rsp)
	movl %r11d, 0x2c(%rsp)
	movl %ecx, 0x30(%rsp)
	cmpq %r8, %rax
	setne %al
	movzbl %al, %eax
	cmpq %r8, %r9
	setne %cl
	movzbl %cl, %ecx
	orl %ecx, %eax
	movl %eax, 0x24(%rsp)
	movzbl %gs:0x27a, %eax
	movl %eax, 0x58(%rsp)
	movl $0x48, %ecx
	rdmsr
	cmpb 0x58(%rsp), %al
	setne %dl
	movzbl %dl, %ecx
	shll $14, %ecx
	orl %ecx, 0x24(%rsp)
	leaq 0x38(%rsp), %rcx
	callq *__imp_KeGetCurrentProcessorNumberEx(%rip)
	cmpl 0x28(%rsp), %eax
	setne %dl
	movzbl %dl, %ecx
	shll $2, %ecx
	orl %ecx, 0x24(%rsp)
	movzwl 0x38(%rsp), %eax
	cmpw 0x2c(%rsp), %ax
	setne %dl
	movzbl %dl, %ecx
	shll $3, %ecx
	orl %ecx, 0x24(%rsp)
	movzbl 0x3a(%rsp), %ecx
	cmpl 0x30(%rsp), %ecx
	setne %dl
	movzbl %dl, %ecx
	shll $4, %ecx
	orl %ecx, 0x24(%rsp)
	callq *__imp_KeGetCurrentProcessorNumber(%rip)
	cmpl 0x28(%rsp), %eax
	setne %dl
	movzbl %dl, %ecx
	shll $5, %ecx
	orl %ecx, 0x24(%rsp)
	cmpl $0x1f80, 0x20(%rsp)
	setne %dl
	movzbl %dl, %ecx
	shll $6, %ecx
	orl %ecx, 0x24(%rsp)
	movq 0x42(%rsp), %rax
	cmpq %gs:0x0, %rax
	setne %dl
	movzbl %dl, %ecx
	shll $7, %ecx
	orl %ecx, 0x24(%rsp)
	movq 0x4c(%rsp), %rax
	cmpq %gs:0x38, %rax
	setne %dl
	movzbl %dl, %ecx
	shll $8, %ecx
	orl %ecx, 0x24(%rsp)
	movzwl 0x54(%rsp), %eax
	cmpw %gs:0x2f0, %ax
	setne %dl
	movzbl %dl, %ecx
	shll $9, %ecx
	orl %ecx, 0x24(%rsp)
	movzwl 0x56(%rsp), %eax
	cmpl %gs:0x2f2, %eax
	setne %dl
	movzbl %dl, %ecx
	shll $10, %ecx
	orl %ecx, 0x24(%rsp)
	movzwl 0x54(%rsp), %ecx
	andl $0xfff8, %ecx
	movq 0x42(%rsp), %rdx
	addq %rcx, %rdx
	movzwl 2(%rdx), %eax
	movzbl 4(%rdx), %ecx
	shlq $16, %rcx
	orq %rcx, %rax
	movzbl 7(%rdx), %ecx
	shlq $24, %rcx
	orq %rcx, %rax
	movl 8(%rdx), %ecx
	shlq $32, %rcx
	orq %rcx, %rax
	cmpq %gs:0x8, %rax
	setne %dl
	movzbl %dl, %ecx
	shll $11, %ecx
	orl %ecx, 0x24(%rsp)
	movl $0x2ed0, %ecx
	movl %gs:(%rcx), %eax
	incl %gs:(%rcx)
	movl %gs:(%rcx), %edx
	subl %eax, %edx
	cmpl $1, %edx
	setne %dl
	movl %eax, %gs:(%rcx)
	movzbl %dl, %ecx
	shll $13, %ecx
	orl %ecx, 0x24(%rsp)
	movl 0x24(%rsp), %eax
	addq $0x60, %rsp
	retq
.seh_endproc

/* Deliberately has no .seh_proc record. The PE translator must discover this
 * leaf through the direct call from DriverEntry. */
.globl seh_gs_leaf_fixture
.def seh_gs_leaf_fixture; .scl 2; .type 32; .endef
seh_gs_leaf_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	xorl %ecx, %ecx
	jz 1f
	movl $1, %eax
	retq
1:
	movq %gs:0x188, %rax
	movq %gs:0x20, %rdx
	movq 8(%rdx), %rcx
	cmpq %rcx, %rax
	setne %al
	movzbl %al, %eax
	retq

/* No unwind record. This address-taken leaf is reached through an indirect
 * tail dispatch after a RIP-relative LEA. */
.globl seh_gs_leaf_dispatch_fixture
.def seh_gs_leaf_dispatch_fixture; .scl 2; .type 32; .endef
seh_gs_leaf_dispatch_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	leaq seh_gs_leaf_fixture(%rip), %rax
	jmpq *%rax

/* Long non-yielding window for injecting a real host NMI while this NT task
 * owns its KPCR FS view. */
.globl seh_gs_nmi_window_fixture
.def seh_gs_nmi_window_fixture; .scl 2; .type 32; .endef
seh_gs_nmi_window_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	rdtsc
	shlq $32, %rdx
	orq %rdx, %rax
	movq %rax, %r8
.Lseh_nmi_window:
	pause
	rdtsc
	shlq $32, %rdx
	orq %rdx, %rax
	subq %r8, %rax
	cmpq $2000000000, %rax
	jb .Lseh_nmi_window
	jmp seh_gs_context_fixture

/* No unwind record. This target is rooted only by a relocated static code
 * pointer in seh_semantic_test.c. */
.globl seh_gs_relocated_leaf_fixture
.def seh_gs_relocated_leaf_fixture; .scl 2; .type 32; .endef
seh_gs_relocated_leaf_fixture:
	.byte 0xf3, 0x0f, 0x1e, 0xfa
	movq %gs:0x188, %rax
	movq %gs:0x20, %rdx
	movq 8(%rdx), %rcx
	cmpq %rcx, %rax
	setne %al
	movzbl %al, %eax
	retq
.globl seh_gs_relocated_leaf_fixture_end
seh_gs_relocated_leaf_fixture_end:

/* Exercise generated import thunks independently of genuine driver code.
 * Fourth and fifth arguments, caller locals, and all nonvolatile GPRs must
 * survive both ordinary imports and a blocking wait. */
.globl seh_import_abi_fixture
.def seh_import_abi_fixture; .scl 2; .type 32; .endef
.seh_proc seh_import_abi_fixture
seh_import_abi_fixture:
    .byte 0xf3, 0x0f, 0x1e, 0xfa
    pushq %rbx
    .seh_pushreg %rbx
    pushq %rbp
    .seh_pushreg %rbp
    pushq %rsi
    .seh_pushreg %rsi
    pushq %rdi
    .seh_pushreg %rdi
    pushq %r12
    .seh_pushreg %r12
    pushq %r13
    .seh_pushreg %r13
    pushq %r14
    .seh_pushreg %r14
    pushq %r15
    .seh_pushreg %r15
    subq $0x128, %rsp
    .seh_stackalloc 0x128
    movdqu %xmm6, 0xb0(%rsp)
    .seh_savexmm %xmm6, 0xb0
    movdqu %xmm15, 0xc0(%rsp)
    .seh_savexmm %xmm15, 0xc0
    .seh_endprologue
    movq $17965824, %rbx
    movq $17965825, %rbp
    movq $17965826, %rsi
    movq $17965827, %rdi
    movq $17965828, %r12
    movq $17965829, %r13
    movq $17965830, %r14
    movq $17965831, %r15
    pcmpeqd %xmm6, %xmm6
    pcmpeqd %xmm15, %xmm15
    movq $0x24681357, 0xa8(%rsp)
    leaq 0x40(%rsp), %rcx
    leaq seh_import_abi_fixture(%rip), %rdx
    movq $0x13579bdf, %r8
    callq *__imp_KeInitializeDpc(%rip)
    cmpq $0x13579bdf, 0x60(%rsp)
    jne .Limport_abi_argument
    leaq 0xe0(%rsp), %rcx
    callq *__imp_KeInitializeTimer(%rip)
    leaq 0xe0(%rsp), %rcx
    movq $-600000000, %rdx
    xorl %r8d, %r8d
    leaq 0x40(%rsp), %r9
    callq *__imp_KeSetTimerEx(%rip)
    leaq 0xe0(%rsp), %rcx
    callq *__imp_KeCancelTimer(%rip)
    testb %al, %al
    jz .Limport_abi_argument
    leaq 0x40(%rsp), %rax
    cmpq %rax, 0x110(%rsp)
    jne .Limport_abi_argument
    leaq 0x80(%rsp), %rcx
    xorl %edx, %edx
    xorl %r8d, %r8d
    callq *__imp_KeInitializeEvent(%rip)
    movq $-10000, 0xa0(%rsp)
    leaq 0xa0(%rsp), %rax
    movq %rax, 0x20(%rsp)
    leaq 0x80(%rsp), %rcx
    xorl %edx, %edx
    xorl %r8d, %r8d
    movl $1, %r9d
    callq *__imp_KeWaitForSingleObject(%rip)
    cmpl $0x102, %eax
    jne .Limport_abi_wait
    cmpq $0x24681357, 0xa8(%rsp)
    jne .Limport_abi_stack
    cmpq $17965824, %rbx
    jne .Limport_abi_register
    cmpq $17965825, %rbp
    jne .Limport_abi_register
    cmpq $17965826, %rsi
    jne .Limport_abi_register
    cmpq $17965827, %rdi
    jne .Limport_abi_register
    cmpq $17965828, %r12
    jne .Limport_abi_register
    cmpq $17965829, %r13
    jne .Limport_abi_register
    cmpq $17965830, %r14
    jne .Limport_abi_register
    cmpq $17965831, %r15
    jne .Limport_abi_register
    pmovmskb %xmm6, %eax
    cmpl $0xffff, %eax
    jne .Limport_abi_register
    pmovmskb %xmm15, %eax
    cmpl $0xffff, %eax
    jne .Limport_abi_register
    xorl %eax, %eax
    jmp .Limport_abi_done
.Limport_abi_argument:
    movl $1, %eax
    jmp .Limport_abi_done
.Limport_abi_wait:
    movl $2, %eax
    jmp .Limport_abi_done
.Limport_abi_stack:
    movl $3, %eax
    jmp .Limport_abi_done
.Limport_abi_register:
    movl $4, %eax
.Limport_abi_done:
    movdqu 0xb0(%rsp), %xmm6
    movdqu 0xc0(%rsp), %xmm15
    addq $0x128, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    retq
.seh_endproc
