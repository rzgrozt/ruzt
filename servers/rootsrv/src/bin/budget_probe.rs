//! Trusted test boot server. Never packaged by the normal launcher.
#![no_std]
#![no_main]

use ruzt_abi::{
    IpcMessage, PROCESS_EXITED, ROOTSRV_BOOT_PROGRAMS, ROOTSRV_UNLOCK_UNTYPED, ROOTSRV_UNTYPED,
};
use ruzt_runtime::{debug_print, runtime_init, syscall::exit};

const PROGRAM: u64 = 5;
const EXIT: u64 = 6;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    runtime_init(main)
}

fn main() -> ! {
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "budget-worker", PROGRAM)
        .expect("open trusted test worker");
    // The child gets its private address space and no ordinary capability slots.
    let grants = IpcMessage::default();
    ruzt_ipc::spawn_program(PROGRAM, EXIT, &grants, 0, ROOTSRV_UNTYPED)
        .expect("spawn with ordinary budget");
    let limited = ruzt_ipc::wait_process(EXIT).expect("wait for ordinary worker");
    assert_eq!((limited.kind, limited.code), (PROCESS_EXITED, 17));
    ruzt_ipc::delete(EXIT).expect("clear ordinary status");

    for _ in 0..2 {
        ruzt_ipc::spawn_program(PROGRAM, EXIT, &grants, 0, ROOTSRV_UNLOCK_UNTYPED)
            .expect("spawn with isolated unlock budget");
        let status = ruzt_ipc::wait_process(EXIT).expect("wait for private worker reaping");
        assert_eq!((status.kind, status.code), (PROCESS_EXITED, 0));
        ruzt_ipc::delete(EXIT).expect("clear reaped status");
    }
    debug_print(format_args!(
        "budget probe: 64 MiB private mappings survived two isolated launches\n"
    ));
    exit(0)
}
