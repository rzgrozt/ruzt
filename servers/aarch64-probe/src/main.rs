//! Freestanding native ELF used to test actual AArch64 user-image loading.
#![cfg_attr(all(target_arch = "aarch64", target_os = "none"), no_std, no_main)]

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn main() {
    println!("Build aarch64-probe for aarch64-unknown-none-softfloat");
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod native {
    use core::arch::asm;
    use ruzt_abi::{CapOp, ErrorCode, SyscallNumber, WaitEvent, WAIT_NOTIFICATION};

    static mut INITIALIZED: u64 = 0x4658_a50c_51ae_4218;
    static mut ZEROED: u64 = 0;

    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text.entry")]
    extern "C" fn _start(mode: u64, signal: u64, read_only: u64) -> ! {
        if mode == 3 {
            if !run_timed_loop(signal) {
                exit(12)
            }
            // SAFETY: Task A owns its writable BSS page. This check also
            // observes that resumption selected A's TTBR0, not its peer's.
            if unsafe { (&raw mut ZEROED).read_volatile() } != 1 {
                exit(13)
            }
            exit(0)
        }
        if mode == 4 {
            exit(u64::from(
                call(SyscallNumber::DebugPutChar as u64, b'B'.into(), 0) != 0,
            ))
        }

        if mode == 1 {
            // SAFETY: This is the intentional ordinary synchronous
            // breakpoint used by the test's second EL0 launch.
            unsafe { asm!("brk #0x793", options(nomem, nostack)) };
            exit(1)
        }
        if mode == 2 {
            // SAFETY: This BSS object belongs to the currently selected
            // user image. The prior launch wrote its own slot number here.
            let previous = unsafe { (&raw mut ZEROED).read_volatile() };
            let expired = call(SyscallNumber::Invoke as u64, signal, CapOp::Signal as u64)
                == ErrorCode::InvalidCap as u64;
            exit(u64::from(previous != signal || !expired))
        }
        if mode != 0 {
            exit(9);
        }
        // SAFETY: The probe alone owns these writable ELF objects. Volatile
        // reads verify runtime file-backed data and zero-filled storage.
        unsafe {
            if (&raw mut INITIALIZED).read_volatile() != 0x4658_a50c_51ae_4218
                || (&raw mut ZEROED).read_volatile() != 0
            {
                exit(2)
            }
            (&raw mut ZEROED).write_volatile(signal);
        }
        if call(
            SyscallNumber::Invoke as u64,
            read_only,
            CapOp::Signal as u64,
        ) != ErrorCode::CapRightsViolation as u64
        {
            exit(3)
        }
        if call(SyscallNumber::Invoke as u64, u64::MAX, CapOp::Signal as u64)
            != ErrorCode::InvalidCap as u64
        {
            exit(4)
        }
        let peer = if signal == 1 { 3 } else { 1 };
        if call(SyscallNumber::Invoke as u64, peer, CapOp::Signal as u64)
            != ErrorCode::InvalidCap as u64
        {
            exit(10)
        }
        for _ in 0..2 {
            if call(SyscallNumber::Invoke as u64, signal, CapOp::Signal as u64)
                != ErrorCode::Ok as u64
            {
                exit(5)
            }
        }
        let mut event = WaitEvent::default();
        let dest = (&raw mut event) as u64;
        let read = (&raw const read_only) as u64;
        let write = (&raw const signal) as u64;
        if call_args(SyscallNumber::WaitAnyUntil as u64, 0, 1, dest) != ErrorCode::BadMessage as u64
            || call_args(SyscallNumber::WaitAnyUntil as u64, read, 1, 0)
                != ErrorCode::BadMessage as u64
            || call_args(SyscallNumber::WaitAnyUntil as u64, write, 1, dest)
                != ErrorCode::CapRightsViolation as u64
        {
            exit(14)
        }
        if event.kind != 0
            || event.index != 0
            || call_args(SyscallNumber::WaitAnyUntil as u64, read, 2, dest)
                != ErrorCode::NotImplemented as u64
        {
            exit(16)
        }
        if call_args(SyscallNumber::WaitAnyUntil as u64, read, 1, dest) != ErrorCode::Ok as u64
            || event.kind != WAIT_NOTIFICATION
            || event.index != 0
            || call_args(SyscallNumber::WaitAnyUntil as u64, read, 1, dest)
                != ErrorCode::TimedOut as u64
        {
            exit(15)
        }
        if call(0xffff, 0, 0) != ErrorCode::NotImplemented as u64 {
            exit(6)
        }
        if call(SyscallNumber::DebugPutChar as u64, b'U'.into(), 0) != ErrorCode::Ok as u64 {
            exit(7)
        }
        exit(0)
    }

    fn run_timed_loop(duration: u64) -> bool {
        let (observed, status): (u64, u64);
        const SENTINEL: u64 = 0x517a;
        // SAFETY: Only the timed launch enables EL0 reads of this counter.
        // The sentinel is initialized before SVC arms the timer. The task
        // reads back only its own known value after the EL0 IRQ and reentry.
        // The three scratch registers are clobbered within this block.
        unsafe {
            asm!(
                "mov x20, {sentinel}",
                "svc #0",
                "isb",
                "mrs {start}, cntvct_el0",
                "3:",
                "isb",
                "mrs {now}, cntvct_el0",
                "sub {elapsed}, {now}, {start}",
                "cmp {elapsed}, {duration}",
                "b.lo 3b",
                "mov {observed}, x20",
                sentinel = const SENTINEL,
                start = out(reg) _,
                now = out(reg) _,
                elapsed = out(reg) _,
                duration = in(reg) duration,
                in("x8") SyscallNumber::DebugPutChar as u64,
                inlateout("x0") u64::from(b'A') => status,
                observed = lateout(reg) observed,
                out("x20") _,
                options(nomem, nostack),
            );
        }
        status == ErrorCode::Ok as u64 && observed == SENTINEL
    }

    fn call(number: u64, arg0: u64, arg1: u64) -> u64 {
        call_args(number, arg0, arg1, 0)
    }

    fn call_args(number: u64, arg0: u64, arg1: u64, arg2: u64) -> u64 {
        let result: u64;
        // SAFETY: The native EL0 ABI passes scalar arguments in x0..x5 and
        // the operation in x8. The optional polling arguments point to
        // the caller's initialized, live source list and output buffer.
        unsafe {
            asm!(
                "svc #0",
                in("x8") number,
                inlateout("x0") arg0 => result,
                in("x1") arg1,
                in("x2") arg2,
                in("x3") 0u64,
                in("x4") 0u64,
                in("x5") 0u64,
                options(nostack),
            );
        }
        result
    }

    fn exit(code: u64) -> ! {
        let _ = call(SyscallNumber::Exit as u64, code, 0);
        loop {
            core::hint::spin_loop()
        }
    }

    #[panic_handler]
    fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
        exit(8)
    }
}
