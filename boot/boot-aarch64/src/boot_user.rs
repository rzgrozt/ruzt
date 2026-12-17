//! Initial staged ELF task and its narrowly scoped native EL0 ABI exercise.
//! This is not general process creation, scheduling, or an IPC object table.
use crate::bare::Serial;
use crate::boot_image::{InitialImage, STACK};
use core::{
    arch::global_asm,
    fmt::Write,
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};
use ruzt_abi::{CapOp, CapRights, ErrorCode, SyscallNumber, PROCESS_EXITED, PROCESS_FAULTED};
use ruzt_cap::{CapSlot, CapType, NotificationId, NULL_SLOT};

global_asm!(include_str!("user.S"));

unsafe extern "C" {
    static resume_boot_kernel: u8;
    fn enter_boot_user(entry: usize, stack: usize, mode: u64, write: u64, read: u64) -> u64;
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
const NOTIFICATION: NotificationId = NotificationId(1);
const SIGNAL_SLOT: u64 = 1;
const READ_SLOT: u64 = 2;
const INITIAL: [CapSlot; 3] = [
    NULL_SLOT,
    CapSlot {
        cap_type: CapType::Notification(NOTIFICATION),
        rights: CapRights::WRITE,
        badge: 0,
    },
    CapSlot {
        cap_type: CapType::Notification(NOTIFICATION),
        rights: CapRights::READ,
        badge: 0,
    },
];

static TEXT_START: AtomicUsize = AtomicUsize::new(0);
static TEXT_END: AtomicUsize = AtomicUsize::new(0);
static GRANTS_LIVE: AtomicU32 = AtomicU32::new(0);
static PENDING: AtomicBool = AtomicBool::new(false);
static SIGNALS: AtomicU32 = AtomicU32::new(0);
static RIGHTS_DENIALS: AtomicU32 = AtomicU32::new(0);
static INVALID_CAPS: AtomicU32 = AtomicU32::new(0);
static UNKNOWN_CALLS: AtomicU32 = AtomicU32::new(0);

const fn status(kind: u32, detail: u32) -> u64 {
    ((kind as u64) << 32) | detail as u64
}

fn terminate(frame: &mut UserFrame, value: u64) {
    GRANTS_LIVE.store(0, Ordering::Relaxed);
    frame.gpr = [0; 31];
    frame.gpr[0] = value;
    frame.sp = 0;
    frame.elr = (&raw const resume_boot_kernel).addr() as u64;
    frame.spsr = EL1H_MASKED;
}

fn invoke_cap(slot: u64, operation: u64) -> ErrorCode {
    let cap = usize::try_from(slot)
        .ok()
        .and_then(|index| INITIAL.get(index))
        .filter(|entry| entry.cap_type == CapType::Notification(NOTIFICATION));
    let Some(cap) = cap.filter(|_| GRANTS_LIVE.load(Ordering::Relaxed) != 0) else {
        INVALID_CAPS.fetch_add(1, Ordering::Relaxed);
        return ErrorCode::InvalidCap;
    };
    if operation != CapOp::Signal as u64 {
        return ErrorCode::NotImplemented;
    }
    if !cap.rights.contains(CapRights::WRITE) {
        RIGHTS_DENIALS.fetch_add(1, Ordering::Relaxed);
        return ErrorCode::CapRightsViolation;
    }
    PENDING.store(true, Ordering::Relaxed);
    SIGNALS.fetch_add(1, Ordering::Relaxed);
    ErrorCode::Ok
}

#[unsafe(no_mangle)]
extern "C" fn boot_el0_dispatch(frame: &mut UserFrame) {
    let syndrome = (frame.esr >> 26) as u32;
    let instruction = frame.elr as usize;
    let stack = frame.sp as usize;
    let execute = TEXT_START.load(Ordering::Relaxed)..TEXT_END.load(Ordering::Relaxed);

    if frame.spsr & 0xf != 0
        || !instruction.is_multiple_of(4)
        || !execute.contains(&instruction)
        || !stack.is_multiple_of(16)
        || !(STACK.start..=STACK.end).contains(&stack)
        || syndrome != SVC64
        || frame.esr & 0xffff != 0
    {
        terminate(frame, status(PROCESS_FAULTED, syndrome));
        return;
    }

    frame.gpr[0] = match SyscallNumber::from(frame.gpr[8]) {
        SyscallNumber::Invoke => invoke_cap(frame.gpr[0], frame.gpr[1]) as u64,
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
        _ => {
            UNKNOWN_CALLS.fetch_add(1, Ordering::Relaxed);
            ErrorCode::NotImplemented as u64
        }
    };
}

pub(super) fn verify_el0(image: &InitialImage) {
    TEXT_START.store(image.executable.start, Ordering::Relaxed);
    TEXT_END.store(image.executable.end, Ordering::Relaxed);
    for (mode, expected) in [
        (0, status(PROCESS_EXITED, 0)),
        (1, status(PROCESS_FAULTED, BRK64)),
    ] {
        // SAFETY: The bootstrap owns the mapped user stack page. Entry
        // points at file-backed executable bytes validated by the loader.
        // This fixture has no concurrent execution and keeps IRQ masked.
        GRANTS_LIVE.store(u32::from(mode == 0), Ordering::Relaxed);
        let observed = unsafe {
            core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len());
            enter_boot_user(image.entry, STACK.end, mode, SIGNAL_SLOT, READ_SLOT)
        };
        assert_eq!(observed, expected);
        assert_eq!(GRANTS_LIVE.load(Ordering::Relaxed), 0);
        if mode == 0 {
            assert!(PENDING.swap(false, Ordering::Relaxed));
            assert_eq!(SIGNALS.load(Ordering::Relaxed), 1);
            assert_eq!(RIGHTS_DENIALS.load(Ordering::Relaxed), 1);
            assert_eq!(INVALID_CAPS.load(Ordering::Relaxed), 1);
            assert_eq!(UNKNOWN_CALLS.load(Ordering::Relaxed), 1);
            let _ = writeln!(
                Serial,
                "\nruzt-aarch64: native ELF verified data, denied rights and returned through SVC"
            );
        } else {
            let _ = writeln!(
                Serial,
                "ruzt-aarch64: native ELF synchronous fault contained in EL1"
            );
        }
    }
}
