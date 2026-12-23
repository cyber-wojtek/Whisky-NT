/* SPDX-License-Identifier: GPL-2.0 */
.text
.globl DriverEntry
.def DriverEntry; .scl 2; .type 32; .endef
DriverEntry:
    endbr64
    leaq .Lread_kpcr(%rip), %r8
    cmpb $0x64, (%r8)
    jne .Lfail
.Lread_kpcr:
    movq %gs:0x18, %rax
    testq %rax, %rax
    jz .Lfail
    cmpq %rax, 0x18(%rax)
    jne .Lfail
    leaq .Lunload(%rip), %rax
    movq %rax, 0x68(%rcx)
    xorl %eax, %eax
    retq
.Lfail:
    movl $0xc0000001, %eax
    retq
.Lunload:
    endbr64
    retq
#ifdef WHISKY_TEST_UNDISCOVERED_GS
    /* A byte-aligned indirect branch could enter after the final RET. */
    movq %gs:0x18, %rax
    retq
#endif
.data
    .quad DriverEntry
#ifdef WHISKY_TEST_UNIMPLEMENTED_IMPORT
    /* Keep an IAT reference without making the fixture call the import. */
    .quad __imp_WhiskyFixtureUnresolvedExport
    .quad __imp_KeGetCurrentProcessorNumberEx
#endif
