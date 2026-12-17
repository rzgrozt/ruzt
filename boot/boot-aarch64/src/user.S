// Controlled EL0 smoke, not the generic scheduler's process launch path.
.section .text.boot_user, "ax"
.global enter_boot_user
.type enter_boot_user, %function
enter_boot_user:
    // Keep the suspended caller's AAPCS64 continuation in supervisor RAM.
    stp x19, x20, [sp, #-16]!
    stp x21, x22, [sp, #-16]!
    stp x23, x24, [sp, #-16]!
    stp x25, x26, [sp, #-16]!
    stp x27, x28, [sp, #-16]!
    stp x29, x30, [sp, #-16]!
    msr elr_el1, x0
    msr sp_el0, x1
    msr tpidr_el0, xzr
    msr tpidrro_el0, xzr
    msr cpacr_el1, xzr
    mov x2, #0x3c0               // EL0t; asynchronous exception masks retained.
    msr spsr_el1, x2
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    mov x16, xzr
    mov x17, xzr
    mov x18, xzr
    mov x19, xzr
    mov x20, xzr
    mov x21, xzr
    mov x22, xzr
    mov x23, xzr
    mov x24, xzr
    mov x25, xzr
    mov x26, xzr
    mov x27, xzr
    mov x28, xzr
    mov x29, xzr
    mov x30, xzr
    eret
.size enter_boot_user, . - enter_boot_user

.global resume_boot_kernel
.type resume_boot_kernel, %function
resume_boot_kernel:
    ldp x29, x30, [sp], #16
    ldp x27, x28, [sp], #16
    ldp x25, x26, [sp], #16
    ldp x23, x24, [sp], #16
    ldp x21, x22, [sp], #16
    ldp x19, x20, [sp], #16
    ret
.size resume_boot_kernel, . - resume_boot_kernel

.global boot_el0_vector
.type boot_el0_vector, %function
boot_el0_vector:
    sub sp, sp, #288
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
    mrs x16, esr_el1
    stp x30, x16, [sp, #240]
    mrs x16, elr_el1
    mrs x17, spsr_el1
    stp x16, x17, [sp, #256]
    mrs x16, sp_el0
    stp x16, xzr, [sp, #272]
    mov x0, sp
    bl boot_el0_dispatch
    ldp x16, x17, [sp, #256]
    msr elr_el1, x16
    msr spsr_el1, x17
    ldr x16, [sp, #272]
    msr sp_el0, x16
    ldr x30, [sp, #240]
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
    add sp, sp, #288
    eret
.size boot_el0_vector, . - boot_el0_vector

// User code and its stacks occupy separate, page-sized ELF segments.
.section .user.text, "ax"
.global boot_user_normal
boot_user_normal:
    stp x19, x20, [sp, #-16]!
    mov x19, #0x5221
    mov x20, #0x8612
    mov x0, #'U'
    mov x8, #{debug_putchar}
    svc #0
    cbnz x0, .Luser_fail
    mov x8, #0xffff
    svc #0
    cmp x0, #{not_implemented}
    b.ne .Luser_fail
    mov x9, #0x5221
    cmp x19, x9
    b.ne .Luser_fail
    mov x9, #0x8612
    cmp x20, x9
    b.ne .Luser_fail
    ldp x19, x20, [sp], #16
    mov x0, xzr
    mov x8, #{exit}
    svc #0
    brk #0x791
.Luser_fail:
    mov x0, #1
    mov x8, #{exit}
    svc #0
    brk #0x792

.global boot_user_fault
boot_user_fault:
    brk #0x793
    brk #0x794
