.section .text.secondary, "ax"
.global arm_secondary_start
.type arm_secondary_start, %function
arm_secondary_start:
    // PSCI supplies x0 = immutable EL1 bootstrap arguments in RAM.
    msr daifset, #15
    mrs x1, CurrentEL
    cmp x1, #4
    b.ne .Lsecondary_park
    msr spsel, #1
    ldr x1, [x0]                 // Per-CPU stack end.
    mov sp, x1
    adrp x1, exception_vectors
    add x1, x1, :lo12:exception_vectors
    msr vbar_el1, x1
    isb
    bl arm_secondary_entry
.Lsecondary_park:
    wfe
    b .Lsecondary_park
.size arm_secondary_start, . - arm_secondary_start
