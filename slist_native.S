        .text
        .globl native_slist_push
native_slist_push:
        pushq   %rbx
        movq    %rcx, %r10
        movq    %rdx, %r11
1:
        movq    (%r10), %rax
        movq    8(%r10), %rdx
        movq    %rdx, %r8
        andq    $-16, %r8
        movq    %r8, (%r11)
        leaq    0x10001(%rax), %rbx
        movq    %r11, %rcx
        lock cmpxchg16b (%r10)
        jne     1b
        movq    %r8, %rax
        popq    %rbx
        retq

        .globl native_slist_pop
native_slist_pop:
        pushq   %rbx
        movq    %rcx, %r10
1:
        movq    (%r10), %rax
        movq    8(%r10), %rdx
        movq    %rdx, %r8
        andq    $-16, %r8
        testq   %r8, %r8
        je      2f
        movq    (%r8), %rcx
        movq    %rax, %rbx
        decw    %bx
        lock cmpxchg16b (%r10)
        jne     1b
        movq    %r8, %rax
        popq    %rbx
        retq
2:
        lock orq $0, (%r10)
        xorl    %eax, %eax
        popq    %rbx
        retq
