//! Isolated native EL0 bootstrap exercise. This is not a task loader,
//! scheduler, or multi-process address-space implementation.
use crate::bare::Serial;
use core::{arch::global_asm, fmt::Write, ops::Range};
use ruzt_abi::{ErrorCode, SyscallNumber, PROCESS_EXITED, PROCESS_FAULTED};

global_asm!(
    include_str!("user.S"),
    debug_putchar = const SyscallNumber::DebugPutChar as u64,
    not_implemented = const ErrorCode::NotImplemented as u64,
    exit = const SyscallNumber::Exit as u64,
);

unsafe extern "C" {
    static __user_text_start: u8;
    static __user_text_end: u8;
    static __user_code_end: u8;
    static __user_stack_bottom: u8;
    static __user_stack_top: u8;
    static boot_user_normal: u8;
    static boot_user_fault: u8;
    static resume_boot_kernel: u8;

    fn enter_boot_user(entry: usize, stack: usize) -> u64;
}

pub(super) struct UserLayout {
    pub text: Range<usize>,
    pub stack: Range<usize>,
}

pub(super) fn layout() -> UserLayout {
    UserLayout {
        text: (&raw const __user_text_start).addr()..(&raw const __user_text_end).addr(),
        stack: (&raw const __user_stack_bottom).addr()..(&raw const __user_stack_top).addr(),
    }
}

#[repr(C)]
struct UserFrame {
    gpr: [u64; 31],
    esr: u64,
    elr: u64,
    spsr: u64,
    sp: u64,
    _padding: u64,
}

const _: () = assert!(size_of::<UserFrame>() == 288);
const _: () = assert!(core::mem::offset_of!(UserFrame, esr) == 248);
const _: () = assert!(core::mem::offset_of!(UserFrame, sp) == 272);
const EL1H_MASKED: u64 = 0x3c5;
const SVC64: u32 = 0x15;
const BRK64: u32 = 0x3c;

const fn status(kind: u32, detail: u32) -> u64 {
    ((kind as u64) << 32) | detail as u64
}

fn terminate(frame: &mut UserFrame, value: u64) {
    frame.gpr = [0; 31];
    frame.gpr[0] = value;
    frame.sp = 0;
    frame.elr = (&raw const resume_boot_kernel).addr() as u64;
    frame.spsr = EL1H_MASKED;
}

#[unsafe(no_mangle)]
extern "C" fn boot_el0_dispatch(frame: &mut UserFrame) {
    let user = layout();
    let syndrome = (frame.esr >> 26) as u32;
    let instruction = frame.elr as usize;
    let stack = frame.sp as usize;

    if frame.spsr & 0xf != 0
        || !instruction.is_multiple_of(4)
        || !((user.text.start..(&raw const __user_code_end).addr()).contains(&instruction))
        || !stack.is_multiple_of(16)
        || !(user.stack.start..=user.stack.end).contains(&stack)
        || syndrome != SVC64
        || frame.esr & 0xffff != 0
    {
        terminate(frame, status(PROCESS_FAULTED, syndrome));
        return;
    }

    frame.gpr[0] = match SyscallNumber::from(frame.gpr[8]) {
        SyscallNumber::DebugPutChar => match u8::try_from(frame.gpr[0]) {
            Ok(byte) if byte.is_ascii_graphic() || byte == b' ' => {
                let _ = Serial.write_char(char::from(byte));
                ErrorCode::Ok as u64
            }
            _ => ErrorCode::BadMessage as u64,
        },
        SyscallNumber::Exit => {
            let result = u32::try_from(frame.gpr[0]).map_or_else(
                |_| status(PROCESS_FAULTED, SVC64),
                |code| status(PROCESS_EXITED, code),
            );
            terminate(frame, result);
            return;
        }
        _ => ErrorCode::NotImplemented as u64,
    };
}

pub(super) fn verify_el0() {
    let user = layout();
    for (entry, expected) in [
        (
            (&raw const boot_user_normal).addr(),
            status(PROCESS_EXITED, 0),
        ),
        (
            (&raw const boot_user_fault).addr(),
            status(PROCESS_FAULTED, BRK64),
        ),
    ] {
        assert!(user.text.contains(&entry));
        // SAFETY: The bootstrap owns the one mapped user stack page and has
        // no concurrent thread. Entry and the supervisor continuation are
        // immutable assembly symbols with the checked user/kernel mappings.
        let observed = unsafe {
            core::ptr::write_bytes(user.stack.start as *mut u8, 0, user.stack.len());
            enter_boot_user(entry, user.stack.end)
        };
        assert_eq!(observed, expected);
        if expected == status(PROCESS_EXITED, 0) {
            let _ = writeln!(
                Serial,
                "\nruzt-aarch64: EL0 SVC returned and Exit resumed EL1"
            );
        } else {
            let _ = writeln!(
                Serial,
                "ruzt-aarch64: EL0 synchronous fault contained in EL1"
            );
        }
    }
}
