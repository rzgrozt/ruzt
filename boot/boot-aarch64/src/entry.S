.section .text.entry, "ax"
.global _start
.type _start, %function
_start:
    // QEMU virt direct ELF boot, nonsecure EL1, one starting CPU.
    msr daifset, #15
    mrs x0, CurrentEL
    cmp x0, #4
    b.ne .Lhalt
    msr spsel, #1
    adrp x0, __stack_top
    add x0, x0, :lo12:__stack_top
    mov sp, x0
    adrp x0, __bss_start
    add x0, x0, :lo12:__bss_start
    adrp x1, __bss_end
    add x1, x1, :lo12:__bss_end
.Lzero:
    cmp x0, x1
    b.hs .Lvectors
    stp xzr, xzr, [x0], #16
    b .Lzero
.Lvectors:
    adrp x0, exception_vectors
    add x0, x0, :lo12:exception_vectors
    msr vbar_el1, x0
    isb
    bl rust_entry
.Lhalt:
    wfe
    b .Lhalt
.size _start, . - _start

.section .text.vectors, "ax"
.balign 2048
exception_vectors:
    // EL1t (slots 0..3) is unused: the bootstrap runs on SP_EL1.
    .rept 4
    b .Lunexpected
    .balign 128
    .endr
    b .Lsync_spx
    .balign 128
    // Remaining IRQ/FIQ/SError, lower EL, and AArch32 slots fail closed.
    .rept 11
    b .Lunexpected
    .balign 128
    .endr

.Lsync_spx:
    stp x16, x17, [sp, #-16]!
    mrs x16, esr_el1
    lsr x17, x16, #26
    cmp x17, #0x3c           // BRK executed in AArch64.
    b.ne .Lunexpected
    and x16, x16, #0xffff
    mov x17, #0x525a
    cmp x16, x17
    b.ne .Lunexpected
    // This is the only returning bootstrap exception.
    mrs x16, elr_el1
    add x16, x16, #4
    msr elr_el1, x16
    ldp x16, x17, [sp], #16
    eret

.Lunexpected:
    mrs x0, esr_el1
    mrs x1, elr_el1
    mrs x2, far_el1
    b unexpected_exception
