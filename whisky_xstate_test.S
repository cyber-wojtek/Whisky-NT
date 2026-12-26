/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/linkage.h>
#include <asm/nospec-branch.h>

.text

SYM_FUNC_START(whisky_xstate_save)
	movl $7, %eax
	xorl %edx, %edx
	xsave64 (%rdi)
	RET
SYM_FUNC_END(whisky_xstate_save)

SYM_FUNC_START(whisky_xstate_restore)
	movl $7, %eax
	xorl %edx, %edx
	xrstor64 (%rdi)
	RET
SYM_FUNC_END(whisky_xstate_restore)

SYM_FUNC_START(whisky_xstate_save_mask)
 movl %esi, %eax
 shrq $32, %rsi
 movl %esi, %edx
 xsave64 (%rdi)
 RET
SYM_FUNC_END(whisky_xstate_save_mask)

SYM_FUNC_START(whisky_xstate_restore_mask)
 movl %esi, %eax
 shrq $32, %rsi
 movl %esi, %edx
 xrstor64 (%rdi)
 RET
SYM_FUNC_END(whisky_xstate_restore_mask)

SYM_FUNC_START(whisky_xstate_load_ymm6)
	vmovdqu (%rdi), %ymm6
	RET
SYM_FUNC_END(whisky_xstate_load_ymm6)

SYM_FUNC_START(whisky_xstate_store_ymm6)
	vmovdqu %ymm6, (%rdi)
	RET
SYM_FUNC_END(whisky_xstate_store_ymm6)

/* Linux kernel callers can enter with only eight-byte stack alignment. */
.macro WHISKY_NT_CALL_FRAME size
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	pushq %rbp
	movq %rsp, %rbp
	andq $-16, %rsp
	subq $0x120, %rsp
	/* RAX carries the wrapper continuation until the common frame starts. */
	movq %rax, 0x90(%rsp)
	movq %r10, 0x98(%rsp)
	movq %r11, 0x70(%rsp)
	movq %rcx, 0x50(%rsp)
	movq %rdx, 0x58(%rsp)
	movq %r8, 0x60(%rsp)
	movq %r9, 0x68(%rsp)
	movq %rdi, 0x80(%rsp)
	movq %rsi, 0x88(%rsp)
	movq %rax, 0x78(%rsp)
	leaq 0xa0(%rsp), %rdi
	movq %r11, %rsi
	call whisky_nt_native_callback_enter
	movdqu %xmm0, 0x00(%rsp)
	movdqu %xmm1, 0x10(%rsp)
	movdqu %xmm2, 0x20(%rsp)
	movdqu %xmm3, 0x30(%rsp)
	leaq 0x40(%rsp), %rdi
	call whisky_nt_native_fs_prepare
	movq %rax, 0x48(%rsp)
	movq 0x70(%rsp), %rdi
	call whisky_nt_prepare_callback_target
	movq %rax, 0x70(%rsp)
	movq 0x40(%rsp), %r11
	testq %r11, %r11
	jz 991f
	movl $0xc0000100, %ecx
	movq %r11, %rax
	movq %r11, %rdx
	shrq $32, %rdx
	wrmsr
991:
	/* The helper may return an image thunk.  Restore that callback target
	 * after using r11 for the KPCR FSBASE transition. */
	movq 0x70(%rsp), %r11
	movq 0x50(%rsp), %rcx
	movq 0x58(%rsp), %rdx
	movq 0x60(%rsp), %r8
	movq 0x68(%rsp), %r9
	movq 0x80(%rsp), %rdi
	movq 0x88(%rsp), %rsi
	movq 0x78(%rsp), %rax
	movdqu 0x00(%rsp), %xmm0
	movdqu 0x10(%rsp), %xmm1
	movdqu 0x20(%rsp), %xmm2
	movdqu 0x30(%rsp), %xmm3
	movq 0x70(%rsp), %r11
	movq 0x98(%rsp), %r10
.endm

.macro WHISKY_NT_RETURN_FRAME
	movq %rax, 0x78(%rsp)
	movq %rdx, 0x58(%rsp)
	movdqu %xmm0, 0x00(%rsp)
	movdqu %xmm1, 0x10(%rsp)
	cmpq $0, 0x40(%rsp)
	je 992f
	movl $0xc0000100, %ecx
	movq 0x48(%rsp), %rax
	movq %rax, %rdx
	shrq $32, %rdx
	wrmsr
992:
	leaq 0xa0(%rsp), %rdi
	call whisky_nt_native_callback_leave
	testb %al, %al
	jnz 993f
	movdqu 0x00(%rsp), %xmm0
	movdqu 0x10(%rsp), %xmm1
993:
	movq 0x78(%rsp), %rax
	movq 0x58(%rsp), %rdx
	movq %rbp, %rsp
	popq %rbp
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbx
	RET
.endm

/* Re-establish the current task's KPCR FS view at a PE thunk boundary.
 * The caller saves all Microsoft-ABI volatile argument registers first. */
SYM_FUNC_START(whisky_nt_fs_ensure)
	ENDBR
	pushq %r12
	movq %rdi, %r12
	call whisky_nt_native_fs_prepare
	movq (%r12), %r11
	testq %r11, %r11
	jz 997f
	movl $0xc0000100, %ecx
	movq %r11, %rax
	movq %r11, %rdx
	shrq $32, %rdx
	wrmsr
	popq %r12
	RET
997:
	ud2
SYM_FUNC_END(whisky_nt_fs_ensure)
STACK_FRAME_NON_STANDARD whisky_nt_fs_ensure

/* Called after the import thunk has saved its argument registers and R12.
 * R11 is the nesting index and R12 is KPCR. Keep R11 for the thunk's publish
 * step. The PE caller's post-call RSP is above both return addresses.
 * Capture PreviousMode too, so an Executive exception can abandon a nested
 * C service scope without leaving its temporary mode on the native thread. */
SYM_FUNC_START(whisky_nt_capture_import_caller)
	ENDBR
	imulq $0x9b0, %r11, %rax
	addq 0xf898(%r12), %rax
	movq 0x188(%r12), %r10
	movq %r10, 0x4d0(%rax)
	movzbl 0x232(%r10), %edx
	movb %dl, 0x4d8(%rax)
	movq %rbx, 0x90(%rax)
	leaq 16(%rsp), %r10
	movq %r10, 0x98(%rax)
	movq %rbp, 0xa0(%rax)
	movq %r13, 0xe0(%rax)
	movq %r14, 0xe8(%rax)
	movq %r15, 0xf0(%rax)
	fxsave64 0x100(%rax)
	RET
SYM_FUNC_END(whisky_nt_capture_import_caller)

/* Transfer to a validated Windows target without requiring an ENDBR64 at
 * the unmodified PE entry point.  Leave the wrapper continuation as the
 * target's return address, exactly as the historical push/ret sequence did. */
.macro WHISKY_NT_TRANSFER
	movq %rax, 0x90(%rsp)
	pushq 0x90(%rsp)
	.byte 0x3e
	jmp *%r11
.endm

/* Enter a foreign Microsoft-ABI target without an IBT-checked indirect call. */
SYM_FUNC_START(whisky_call_nt_driver_entry)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_driver_entry)
STACK_FRAME_NON_STANDARD whisky_call_nt_driver_entry

SYM_FUNC_START(whisky_call_nt_system_thread_start)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_system_thread_start)
STACK_FRAME_NON_STANDARD whisky_call_nt_system_thread_start

/* Invoke a Microsoft-ABI KDPC deferred routine with four arguments. */
SYM_FUNC_START(whisky_call_nt_dpc)
	movq %rdi, %r11
	movq %r8, %r10
	movq %rcx, %r8
	movq %r10, %r9
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_dpc)
STACK_FRAME_NON_STANDARD whisky_call_nt_dpc

/* Invoke a three-argument Microsoft-ABI lookaside allocator callback. */
SYM_FUNC_START(whisky_call_nt_lookaside_allocate)
	movq %rdi, %r11
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_lookaside_allocate)
STACK_FRAME_NON_STANDARD whisky_call_nt_lookaside_allocate

SYM_FUNC_START(whisky_call_nt_driver_reinitialization)
    movq %rdi, %r11
    movl %ecx, %r8d
    movq %rsi, %rcx
    WHISKY_NT_CALL_FRAME 0x20
    leaq 1f(%rip), %rax
    WHISKY_NT_TRANSFER
1:
    WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_driver_reinitialization)
STACK_FRAME_NON_STANDARD whisky_call_nt_driver_reinitialization

SYM_FUNC_START(whisky_call_nt_apc_kernel)
	movq %rdi, %r11
	movq %r9, %r10
	movq %r8, %r9
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x30
	movq %r10, 0x20(%rsp)
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_apc_kernel)
STACK_FRAME_NON_STANDARD whisky_call_nt_apc_kernel

SYM_FUNC_START(whisky_call_nt_apc_normal)
	movq %rdi, %r11
	movq %rcx, %rax
	movq %rsi, %rcx
	movq %rax, %r8
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_apc_normal)
STACK_FRAME_NON_STANDARD whisky_call_nt_apc_normal

SYM_FUNC_START(whisky_call_nt_apc_rundown)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_apc_rundown)
STACK_FRAME_NON_STANDARD whisky_call_nt_apc_rundown

/* Invoke an Executive Metrics provider callback using the Windows x64 ABI. */
SYM_FUNC_START(whisky_call_nt_em_callback)
	movq %rdi, %r11
	movq %r9, %rax
	movq %r8, %r9
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x40
	movq 0x90(%rsp), %r10
	movq %r10, 0x20(%rsp)
	movq 56(%rbp), %r10
	movq %r10, 0x28(%rsp)
	movq 64(%rbp), %r10
	movq %r10, 0x30(%rsp)
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_em_callback)
STACK_FRAME_NON_STANDARD whisky_call_nt_em_callback

SYM_FUNC_START(whisky_call_nt_completion)
	movq %rdi, %r11
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_completion)
STACK_FRAME_NON_STANDARD whisky_call_nt_completion

SYM_FUNC_START(whisky_call_nt_notification)
	movq %rdi, %r11
	movq %rdx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_notification)
STACK_FRAME_NON_STANDARD whisky_call_nt_notification

SYM_FUNC_START(whisky_call_nt_registry_callback)
	movq %rdi, %r11
	movq %rdx, %r8
	movl %esi, %edx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_registry_callback)
STACK_FRAME_NON_STANDARD whisky_call_nt_registry_callback

/* Invoke the three-argument RTL_RUN_ONCE initializer in the Windows ABI. */
SYM_FUNC_START(whisky_call_nt_run_once)
	movq %rdi, %r11
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_run_once)
STACK_FRAME_NON_STANDARD whisky_call_nt_run_once

/* Bus-provider GetDmaAdapter returns a full Windows pointer in RAX. */
SYM_FUNC_START(whisky_call_nt_get_dma_adapter)
	movq %rdi, %r11
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_get_dma_adapter)
STACK_FRAME_NON_STANDARD whisky_call_nt_get_dma_adapter

/* Invoke the three-argument ExCallback function using the Windows ABI. */
SYM_FUNC_START(whisky_call_nt_callback)
	movq %rdi, %r11
	movq %rcx, %r9
	movq %rdx, %r8
	movq %rsi, %rdx
	movq %r9, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_callback)
STACK_FRAME_NON_STANDARD whisky_call_nt_callback

/* Invoke POWER_SETTING_CALLBACK with its four Windows arguments. */
SYM_FUNC_START(whisky_call_nt_power_setting_callback)
	movq %rdi, %r11
	movq %r8, %r9
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_power_setting_callback)
STACK_FRAME_NON_STANDARD whisky_call_nt_power_setting_callback

/* (DeviceObject, MinorFunction, PowerState, Context, IoStatus). */
SYM_FUNC_START(whisky_call_nt_power_completion)
	movq %rdi, %r11
	movq %r9, %r10
	movq %r8, %r9
	movl %ecx, %r8d
	movzbl %dl, %edx
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x30
	subq $0x30, %rsp
	movq %r10, 0x20(%rsp)
	call *%r11
	addq $0x30, %rsp
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_power_completion)
STACK_FRAME_NON_STANDARD whisky_call_nt_power_completion

/* Invoke the four-argument IO_PRIORITY_CALLBACK routine. */
SYM_FUNC_START(whisky_call_nt_priority_callback)
	movq %rdi, %r11
	movq %r8, %r9
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_priority_callback)
STACK_FRAME_NON_STANDARD whisky_call_nt_priority_callback

/* Complete OB_SECURITY_METHOD argument vector. Use an ordinary CALL into
 * the prepared ENDBR landing point so host CET tracking remains active. */
SYM_FUNC_START(whisky_call_nt_security_method)
	movq %rdi, %r11
	movq %rsi, %r10
	WHISKY_NT_CALL_FRAME 0x50
	subq $0x50, %rsp
	movq 0x00(%r10), %rcx
	movq 0x08(%r10), %rdx
	movq 0x10(%r10), %r8
	movq 0x18(%r10), %r9
	movq 0x20(%r10), %rax
	movq %rax, 0x20(%rsp)
	movq 0x28(%r10), %rax
	movq %rax, 0x28(%rsp)
	movq 0x30(%r10), %rax
	movq %rax, 0x30(%rsp)
	movq 0x38(%r10), %rax
	movq %rax, 0x38(%rsp)
	movq 0x40(%r10), %rax
	movq %rax, 0x40(%rsp)
	call *%r11
	addq $0x50, %rsp
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_security_method)
STACK_FRAME_NON_STANDARD whisky_call_nt_security_method

/* Invoke a two-argument EX_TIMER callback as (Timer, Context). */
SYM_FUNC_START(whisky_call_nt_timer)
	movq %rdi, %r11
	movq %rdx, %r10
	movq %rsi, %rcx
	movq %r10, %rdx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_timer)
STACK_FRAME_NON_STANDARD whisky_call_nt_timer

/* Invoke an Io work-item routine as (DeviceObject, Context). */
SYM_FUNC_START(whisky_call_nt_work_item)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_work_item)
STACK_FRAME_NON_STANDARD whisky_call_nt_work_item

/* Invoke an Executive work-item routine as (Context). */
SYM_FUNC_START(whisky_call_nt_ex_work_item)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_ex_work_item)
STACK_FRAME_NON_STANDARD whisky_call_nt_ex_work_item

/* Invoke a Windows BOOLEAN predicate with one context argument. */
SYM_FUNC_START(whisky_call_nt_boolean_context)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_boolean_context)
STACK_FRAME_NON_STANDARD whisky_call_nt_boolean_context

/* Invoke an RTL range predicate as (Context, Range). */
SYM_FUNC_START(whisky_call_nt_range_boolean)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_range_boolean)
STACK_FRAME_NON_STANDARD whisky_call_nt_range_boolean

SYM_FUNC_START(whisky_call_nt_dispatch)
	movq %rdi, %r11
	movq %rsi, %rcx
	movq %rdx, %r10
	movq %r10, %rdx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_dispatch)
STACK_FRAME_NON_STANDARD whisky_call_nt_dispatch

/* The caller publishes a preallocated interrupt frame before this bridge.
 * Call the prepared ENDBR landing point with a real return address. */
SYM_FUNC_START(whisky_call_nt_interrupt)
	movq %rdi, %r11
	movq %rsi, %rcx
	movq %rdx, %r10
	movq %r10, %rdx
	WHISKY_NT_CALL_FRAME 0x20
	subq $0x20, %rsp
	call *%r11
	addq $0x20, %rsp
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_interrupt)
STACK_FRAME_NON_STANDARD whisky_call_nt_interrupt

SYM_FUNC_START(whisky_call_nt_synchronize)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	subq $0x20, %rsp
	call *%r11
	addq $0x20, %rsp
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_synchronize)
STACK_FRAME_NON_STANDARD whisky_call_nt_synchronize

SYM_FUNC_START(whisky_call_nt_cancel)
	movq %rdi, %r11
	movq %rsi, %rcx
	movq %rdx, %rdx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_cancel)
STACK_FRAME_NON_STANDARD whisky_call_nt_cancel

/* Invoke a Windows RTL_QUERY_REGISTRY_ROUTINE.  The C entry uses the
 * SysV seven-argument ABI while the PE callback uses the Microsoft ABI:
 * (ValueName, ValueType, ValueData, ValueLength, Context, EntryContext).
 * The final two arguments are written into the native Windows stack slots
 * after the four-register argument area and the required shadow space. */
SYM_FUNC_START(whisky_call_nt_registry_query)
	movq %rdi, %r11
	movq %rsi, %rax
	movq %rcx, %r10
	movq %r9, %rsi
	movq %r8, %r9
	movq %r10, %r8
	movq %rax, %rcx
	WHISKY_NT_CALL_FRAME 0x30
	/* After the two RET-stack pushes the callback sees rsp+0x28 and
	 * rsp+0x30 as its fifth and sixth Microsoft ABI arguments. */
	movq %rsi, 0x20(%rsp)
	movq 0x38(%rbp), %rax
	movq %rax, 0x28(%rsp)
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_registry_query)
STACK_FRAME_NON_STANDARD whisky_call_nt_registry_query

SYM_FUNC_START(whisky_call_nt_extension)
	movq %rdi, %r11
	movq %rcx, %r10
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x30
	movq %r9, 0x20(%rsp)
	movq %r8, %r9
	movq %r10, %r8
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_extension)
STACK_FRAME_NON_STANDARD whisky_call_nt_extension

/* Invoke a Windows comparison callback with an optional third argument. */
SYM_FUNC_START(whisky_call_nt_compare)
	movq %rdi, %r11
	movq %rcx, %r8
	movq %rdx, %r10
	movq %rsi, %rcx
	movq %r10, %rdx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_compare)
STACK_FRAME_NON_STANDARD whisky_call_nt_compare

SYM_FUNC_START(whisky_call_nt_avl_allocate)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_avl_allocate)
STACK_FRAME_NON_STANDARD whisky_call_nt_avl_allocate

SYM_FUNC_START(whisky_call_nt_avl_free)
	movq %rdi, %r11
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_avl_free)
STACK_FRAME_NON_STANDARD whisky_call_nt_avl_free

/* HAL dispatch entries are invoked directly by native Windows code. */
.macro WHISKY_HAL_HOST_ENTER stack_arg=0
	pushq %r12
	subq $0x30, %rsp
	movq %rcx, 0x00(%rsp)
	movq %rdx, 0x08(%rsp)
	movq %r8, 0x10(%rsp)
	movq %r9, 0x18(%rsp)
	movl $0xc0000100, %ecx
	movq %fs:0xb090, %rax
	movq %rax, %rdx
	shrq $32, %rdx
	wrmsr
	movq 0x00(%rsp), %rcx
	movq 0x08(%rsp), %rdx
	movq 0x10(%rsp), %r8
	movq 0x18(%rsp), %r9
.if \stack_arg
	movq 0x60(%rsp), %rax
	movq %rax, 0x20(%rsp)
.endif
.endm

.macro WHISKY_HAL_HOST_RETURN
	/* A sleeping HAL helper can resume its NT frame on a different CPU. */
	movq %rax, %r12
	pushq %rdi
	pushq %rsi
	leaq 0x30(%rsp), %rdi
	call whisky_nt_native_fs_prepare
	popq %rsi
	popq %rdi
	movq 0x20(%rsp), %rax
	movl $0xc0000100, %ecx
	movq %rax, %rdx
	shrq $32, %rdx
	wrmsr
	movq %r12, %rax
	addq $0x30, %rsp
	popq %r12
	RET
.endm

SYM_FUNC_START(whisky_hal_init_pnp_driver)
	ENDBR
	WHISKY_HAL_HOST_ENTER
	call whisky_nt_HalInitPnpDriver
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_init_pnp_driver)
STACK_FRAME_NON_STANDARD whisky_hal_init_pnp_driver

SYM_FUNC_START(whisky_hal_get_facs_mapping)
	ENDBR
	WHISKY_HAL_HOST_ENTER
	call whisky_nt_HalGetFacsMapping
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_get_facs_mapping)
STACK_FRAME_NON_STANDARD whisky_hal_get_facs_mapping

SYM_FUNC_START(whisky_hal_enumerate_acpi_tables)
	ENDBR
	WHISKY_HAL_HOST_ENTER
	call whisky_nt_HalEnumerateAcpiTables
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_enumerate_acpi_tables)
STACK_FRAME_NON_STANDARD whisky_hal_enumerate_acpi_tables

SYM_FUNC_START(whisky_hal_query_acpi_register)
	ENDBR
	WHISKY_HAL_HOST_ENTER
	call whisky_nt_HalQueryAcpiRegister
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_query_acpi_register)
STACK_FRAME_NON_STANDARD whisky_hal_query_acpi_register

SYM_FUNC_START(whisky_hal_read_acpi_register)
	ENDBR
	WHISKY_HAL_HOST_ENTER 1
	call whisky_nt_HalReadAcpiRegister
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_read_acpi_register)
STACK_FRAME_NON_STANDARD whisky_hal_read_acpi_register

SYM_FUNC_START(whisky_hal_write_acpi_register)
	ENDBR
	WHISKY_HAL_HOST_ENTER 1
	call whisky_nt_HalWriteAcpiRegister
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_write_acpi_register)
STACK_FRAME_NON_STANDARD whisky_hal_write_acpi_register

SYM_FUNC_START(whisky_hal_query_system_information)
	ENDBR
	WHISKY_HAL_HOST_ENTER
	call whisky_nt_HalQuerySystemInformation
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_query_system_information)
STACK_FRAME_NON_STANDARD whisky_hal_query_system_information

SYM_FUNC_START(whisky_hal_get_acpi_table)
	ENDBR
	WHISKY_HAL_HOST_ENTER
	call whisky_nt_HalGetAcpiTable
	WHISKY_HAL_HOST_RETURN
SYM_FUNC_END(whisky_hal_get_acpi_table)
STACK_FRAME_NON_STANDARD whisky_hal_get_acpi_table

/* Invoke an INTERFACE resource query callback with its three NT arguments. */
SYM_FUNC_START(whisky_call_nt_query_resources)
	movq %rdi, %r11
	movq %rcx, %r8
	movq %rsi, %rcx
	WHISKY_NT_CALL_FRAME 0x20
	leaq 1f(%rip), %rax
	WHISKY_NT_TRANSFER
1:
	WHISKY_NT_RETURN_FRAME
SYM_FUNC_END(whisky_call_nt_query_resources)
STACK_FRAME_NON_STANDARD whisky_call_nt_query_resources
