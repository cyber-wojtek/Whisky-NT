#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/ibt.h>
#include <asm/msr.h>
#include <asm/nospec-branch.h>

#define WHISKY_GS_RUNTIME_MARKER 0x5748534b
#define WHISKY_MSR_GS_BASE 0xc0000101
#define WHISKY_CPUNODE_SEG 0xe3

        .extern whisky_gs_error_entry_continue_target
        .text

SYM_FUNC_START(whisky_gs_runtime_entry)
whisky_gs_runtime_entry:
        ENDBR
        movl    $WHISKY_MSR_GS_BASE, %ecx
        rdmsr
        shlq    $32, %rdx
        orq     %rdx, %rax
        testq   %rax, %rax
        jz      .Lentry_return
        cmpq    %rax, 0x18(%rax)
        jne     .Lentry_return

        movq    %rax, %r12
        movl    $WHISKY_GS_RUNTIME_MARKER, %r13d
        movq    $WHISKY_CPUNODE_SEG, %rax
        lslq    %rax, %rax
        andq    $0xfff, %rax
        movq    whisky_gs_per_cpu_offsets(%rip), %r11
        testq   %r11, %r11
        jz      .Lentry_return
        movq    (%r11,%rax,8), %rax
        movq    %rax, %rdx
        shrq    $32, %rdx
        movl    $WHISKY_MSR_GS_BASE, %ecx
        wrmsr

.Lentry_return:
        leaq    8(%rsp), %rax
        pushq   whisky_gs_error_entry_continue_target(%rip)
        ANNOTATE_UNRET_SAFE
        RET
SYM_FUNC_END(whisky_gs_runtime_entry)
        STACK_FRAME_NON_STANDARD whisky_gs_runtime_entry

SYM_FUNC_START(whisky_gs_runtime_restore)
whisky_gs_runtime_restore:
        ENDBR
        cmpl    $WHISKY_GS_RUNTIME_MARKER, %r13d
        jne     .Lrestore_linux_gs
        movq    %r12, %rax
        movq    %r12, %rdx
        shrq    $32, %rdx
        movl    $WHISKY_MSR_GS_BASE, %ecx
        wrmsr
.Lrestore_linux_gs:
        pushq   whisky_gs_error_return_target(%rip)
        ANNOTATE_UNRET_SAFE
        RET
SYM_FUNC_END(whisky_gs_runtime_restore)
STACK_FRAME_NON_STANDARD whisky_gs_runtime_restore
