//! Dedicated QEMU process, installed instead of rootsrv only in its own scratch image.
#![no_std]
#![no_main]

use ruzt_abi::{ErrorCode, SyscallNumber, RANDOM_MAX_BYTES};
use ruzt_runtime::syscall::{exit, random_bytes, syscall};
#[cfg(feature = "qemu-trust-broker")]
mod broker_probe;
#[cfg(any(feature = "qemu-unlock-broker", feature = "qemu-enrolled-unlock"))]
mod unlock_probe;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    ruzt_runtime::runtime_init(main)
}

fn main() -> ! {
    #[cfg(feature = "qemu-enrolled-unlock")]
    unlock_probe::verify_default_enrollment();
    #[cfg(feature = "qemu-unlock-broker")]
    unlock_probe::verify();
    #[cfg(feature = "qemu-trust-broker")]
    broker_probe::verify();
    let mut output = [0x5a; RANDOM_MAX_BYTES + 1];
    // Syscall itself (not just the safe runtime wrapper) rejects a too-large request.
    // SAFETY: The oversized slice is allocated, but forbidden by the syscall's ABI.
    let status = unsafe {
        syscall(
            SyscallNumber::RandomBytes,
            output.as_mut_ptr() as u64,
            output.len() as u64,
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(ErrorCode::from_u64(status), Err(ErrorCode::BadMessage));
    assert_eq!(output, [0x5a; RANDOM_MAX_BYTES + 1]);
    match random_bytes(&mut output[..RANDOM_MAX_BYTES]) {
        Ok(()) => {
            let mut other = [0u8; RANDOM_MAX_BYTES];
            random_bytes(&mut other).expect("second random request");
            assert_ne!(&output[..RANDOM_MAX_BYTES], &other);
            assert_eq!(output[RANDOM_MAX_BYTES], 0x5a);
            // SAFETY: Deliberately invalid null address; kernel validates every
            // mapping and must reject the request without resolving/writing it.
            let status = unsafe { syscall(SyscallNumber::RandomBytes, 0, 8, 0, 0, 0, 0) };
            assert_eq!(ErrorCode::from_u64(status), Err(ErrorCode::BadMessage));
            ruzt_runtime::debug_print(format_args!(
                "entropyprobe: live RDRAND and bounded copy passed\n"
            ));
        }
        Err(ErrorCode::NotImplemented) => {
            assert_eq!(output, [0x5a; RANDOM_MAX_BYTES + 1]);
            ruzt_runtime::debug_print(format_args!(
                "entropyprobe: unavailable source left buffer unchanged\n"
            ));
        }
        Err(error) => panic!("entropy syscall failed: {error:?}"),
    }
    exit(0)
}
