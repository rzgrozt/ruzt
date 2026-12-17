//! Cooperative AArch64 kernel continuation switch.
//!
//! Address-space changes, interrupt trap frames, EL0 state and scheduling
//! ownership belong to the caller. This primitive only switches EL1 stacks
//! under the soft-float AAPCS64 convention.

const SAVED: usize = 12;
const FRAME_BYTES: usize = SAVED * size_of::<u64>();

/// Switch between kernel stacks in the currently active translation root.
///
/// # Safety
///
/// `old_sp` must be writable and `new_sp` must identify a live aligned frame
/// from a previous switch or [init_stack]. Both stacks must be mapped for the
/// whole switch and exclusively owned by this CPU. The caller must mask IRQs
/// and must not publish the outgoing context before its registers are saved.
/// All suspended code must follow the AArch64 soft-float ABI.
#[unsafe(naked)]
pub unsafe extern "C" fn switch(_old_sp: *mut u64, _new_sp: u64) {
    core::arch::naked_asm!(
        "stp x19, x20, [sp, #-16]!",
        "stp x21, x22, [sp, #-16]!",
        "stp x23, x24, [sp, #-16]!",
        "stp x25, x26, [sp, #-16]!",
        "stp x27, x28, [sp, #-16]!",
        "stp x29, x30, [sp, #-16]!",
        "mov x2, sp",
        "str x2, [x0]",
        "mov sp, x1",
        "ldp x29, x30, [sp], #16",
        "ldp x27, x28, [sp], #16",
        "ldp x25, x26, [sp], #16",
        "ldp x23, x24, [sp], #16",
        "ldp x21, x22, [sp], #16",
        "ldp x19, x20, [sp], #16",
        "ret",
    )
}

/// Create a saved frame that enters a fresh stack at `entry`.
///
/// # Safety
///
/// Keep the stack mapped and exclusively owned by this continuation until it
/// exits. Its capacity must also cover whatever `entry` uses after the switch.
/// Do not enter the new continuation until its stack borrow is released.
pub unsafe fn init_stack(stack: &mut [u8], entry: fn() -> !) -> u64 {
    let offset = stack
        .as_ptr()
        .addr()
        .checked_add(stack.len())
        .expect("stack end");
    let alignment_loss = offset & 15;
    let frame_start = stack
        .len()
        .checked_sub(alignment_loss + FRAME_BYTES)
        .expect("stack cannot hold a saved AAPCS64 frame");
    // SAFETY: The checked offset leaves all SAVED slots in the live stack
    // slice. Its address is rounded to the ABI's 16-byte stack alignment.
    let frame = unsafe { &mut *stack.as_mut_ptr().add(frame_start).cast::<[u64; SAVED]>() };
    frame.fill(0);
    frame[1] = entry as usize as u64; // x30, paired with the initial x29.
    frame.as_ptr().addr() as u64
}

/// Select an EL1 stage-1 lower address-space root on the local CPU.
///
/// # Safety
///
/// `root` must identify a valid aligned physical translation table using
/// the current TCR_EL1/MAIR_EL1 configuration and ASID zero. The caller must
/// run at EL1 with interrupts masked. Both configurations must map the
/// executing code, stack and live kernel references identically. This
/// invalidates local translations only; it is not a remote shootdown.
pub unsafe fn select_ttbr0(root: u64) {
    debug_assert_eq!(root & 0xfff, 0);
    // SAFETY: The caller guarantees the root handoff and continuity.
    unsafe {
        core::arch::asm!(
            "dsb ishst", "msr ttbr0_el1, {root}", "isb",
            "tlbi vmalle1", "dsb ish", "isb",
            root = in(reg) root, options(nostack),
        );
    }
}
