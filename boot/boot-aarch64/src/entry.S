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
.global exception_vectors
exception_vectors:
    // EL1t (slots 0..3) is unused: the bootstrap runs on SP_EL1.
    .rept 4
    b .Lunexpected
    .balign 128
    .endr
    b .Lsync_spx
    .balign 128
    b .Lirq_spx
    .balign 128
    // EL1 FIQ/SError fail closed. EL0 AArch64 synchronous traps are
    // handled by the bounded bootstrap syscall/fault dispatcher.
    .rept 2
    b .Lunexpected
    .balign 128
    .endr
    b boot_el0_vector
    .balign 128
    b boot_el0_irq_vector
    .balign 128
    .rept 6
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

// Rust is soft-float and the handler keeps IRQ masked. Preserve every
// general register across the handler; ERET restores the interrupted PSTATE.
.Lirq_spx:
    sub sp, sp, #256
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    stp x30, xzr, [sp, #240]
    bl service_irq
    ldp x30, xzr, [sp, #240]
    ldp x28, x29, [sp, #224]
    ldp x26, x27, [sp, #208]
    ldp x24, x25, [sp, #192]
    ldp x22, x23, [sp, #176]
    ldp x20, x21, [sp, #160]
    ldp x18, x19, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #256
    eret

.Lunexpected:
    mrs x0, esr_el1
    mrs x1, elr_el1
    mrs x2, far_el1
    b unexpected_exception
