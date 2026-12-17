//! A cooperative two-stack EL1 round trip before adding scheduler policy.
use core::sync::atomic::{AtomicU32, Ordering};
use ruzt_hal_aarch64::context;

static PHASE: AtomicU32 = AtomicU32::new(0);
static mut BOOT_SP: u64 = 0;
static mut PEER_SP: u64 = 0;
static mut PEER_STACK: [u8; 8192] = [0; 8192];

fn worker() -> ! {
    assert_eq!(PHASE.swap(1, Ordering::Relaxed), 0);
    // SAFETY: The caller published BOOT_SP before this worker first ran.
    // The single CPU owns both disjoint stacks with IRQs masked.
    unsafe { context::switch(&raw mut PEER_SP, BOOT_SP) };
    assert_eq!(PHASE.swap(3, Ordering::Relaxed), 2);
    // SAFETY: Same handoff as above, now to the boot task's newer frame.
    unsafe { context::switch(&raw mut PEER_SP, BOOT_SP) };
    panic!("completed bootstrap worker resumed");
}

pub(super) fn verify_two_stacks() {
    // SAFETY: The verifier is single-use on the boot CPU with IRQs masked,
    // and the initialized stack remains mapped throughout both round trips.
    unsafe {
        let stack = &raw mut PEER_STACK;
        PEER_SP = context::init_stack(&mut *stack, worker);
        context::switch(&raw mut BOOT_SP, PEER_SP);
        assert_eq!(PHASE.swap(2, Ordering::Relaxed), 1);
        context::switch(&raw mut BOOT_SP, PEER_SP);
    }
    assert_eq!(PHASE.load(Ordering::Relaxed), 3);
}
