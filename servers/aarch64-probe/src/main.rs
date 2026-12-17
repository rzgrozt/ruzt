//! Freestanding native ELF used to test actual AArch64 user-image loading.
#![cfg_attr(all(target_arch = "aarch64", target_os = "none"), no_std, no_main)]

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn main() {
    println!("Build aarch64-probe for aarch64-unknown-none-softfloat");
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod native {
    use core::arch::asm;
    use ruzt_abi::{CapOp, ErrorCode, SyscallNumber};

    static mut INITIALIZED: u64 = 0x4658_a50c_51ae_4218;
    static mut ZEROED: u64 = 0;

    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".text.entry")]
    extern "C" fn _start(mode: u64, signal: u64, read_only: u64) -> ! {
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
            exit(u64::from(previous != signal))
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
        if call(SyscallNumber::Invoke as u64, signal, CapOp::Signal as u64) != ErrorCode::Ok as u64
        {
            exit(5)
        }
        if call(0xffff, 0, 0) != ErrorCode::NotImplemented as u64 {
            exit(6)
        }
        if call(SyscallNumber::DebugPutChar as u64, b'U'.into(), 0) != ErrorCode::Ok as u64 {
            exit(7)
        }
        exit(0)
    }

    fn call(number: u64, arg0: u64, arg1: u64) -> u64 {
        let result: u64;
        // SAFETY: The native EL0 ABI passes scalar arguments in x0..x5 and
        // the operation in x8; this probe passes no user pointers.
        unsafe {
            asm!(
                "svc #0",
                in("x8") number,
                inlateout("x0") arg0 => result,
                in("x1") arg1,
                in("x2") 0u64,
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
