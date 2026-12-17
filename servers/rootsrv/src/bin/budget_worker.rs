//! Writes only its own anonymous pages; no credentials, FPU or external I/O.
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use ruzt_abi::{ErrorCode, PROCESS_ADDRESS_SPACE, ROOTSRV_UNLOCK_UNTYPED};
use ruzt_runtime::{debug_print, runtime_init, syscall::exit};

const BASE: u64 = 0x0000_1000_0000_0000;
const PAGE_BYTES: u64 = 4096;
const BATCH: usize = 64;
const PAGES: usize = 64 * 1024 * 1024 / PAGE_BYTES as usize;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    runtime_init(main)
}

fn main() -> ! {
    const SLOT: u64 = 1;
    assert_eq!(
        ruzt_ipc::split_untyped(ROOTSRV_UNLOCK_UNTYPED, SLOT, 12),
        Err(ErrorCode::InvalidCap)
    );
    for first in (0..PAGES).step_by(BATCH) {
        let address = BASE + first as u64 * PAGE_BYTES;
        match ruzt_ipc::map_anonymous(PROCESS_ADDRESS_SPACE, address, BATCH, true) {
            Ok(()) => {}
            Err(ErrorCode::NoMemory) => {
                debug_print(format_args!(
                    "budget worker: ordinary grant could not map 64 MiB\n"
                ));
                exit(17);
            }
            other => panic!("allocate private scratch: {other:?}"),
        }
        for index in first..(first + BATCH) {
            let page = (BASE + index as u64 * PAGE_BYTES) as *mut u64;
            let marker = 0x5255_5a54_4255_4400u64 ^ index as u64;
            // SAFETY: the current process just mapped this aligned writable page.
            unsafe {
                assert_eq!(page.read_volatile(), 0);
                page.write_volatile(marker);
            }
        }
    }
    for index in 0..PAGES {
        let page = (BASE + index as u64 * PAGE_BYTES) as *const u64;
        // SAFETY: all of the process's private pages are still mapped and live.
        assert_eq!(
            unsafe { page.read_volatile() },
            0x5255_5a54_4255_4400u64 ^ index as u64
        );
    }
    debug_print(format_args!(
        "budget worker: validated all 64 MiB of private pages\n"
    ));
    // Leave the mappings live so the test requires process-exit reclamation.
    exit(0)
}
