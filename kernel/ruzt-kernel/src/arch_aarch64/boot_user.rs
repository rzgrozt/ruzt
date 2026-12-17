//! Initial staged ELF task and its narrowly scoped native EL0 ABI exercise.
//! This is not general process creation, scheduling, or an IPC object table.
use super::bare::{select_task, Serial};
use super::boot_image::{InitialImage, STACK};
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
const fn notification(id: u64, rights: CapRights) -> CapSlot {
    CapSlot {
        cap_type: CapType::Notification(NotificationId(id)),
        rights,
        badge: 0,
    }
}
const SLOTS: [[CapSlot; 5]; 2] = [
    [
        NULL_SLOT,
        notification(1, CapRights::WRITE),
        notification(1, CapRights::READ),
        NULL_SLOT,
        NULL_SLOT,
    ],
    [
        NULL_SLOT,
        NULL_SLOT,
        NULL_SLOT,
        notification(2, CapRights::WRITE),
        notification(2, CapRights::READ),
    ],
];

struct TaskState {
    grants: AtomicBool,
    pending: AtomicBool,
    signals: AtomicU32,
    rights: AtomicU32,
    invalid: AtomicU32,
    unknown: AtomicU32,
}
impl TaskState {
    const fn new() -> Self {
        Self {
            grants: AtomicBool::new(false),
            pending: AtomicBool::new(false),
            signals: AtomicU32::new(0),
            rights: AtomicU32::new(0),
            invalid: AtomicU32::new(0),
            unknown: AtomicU32::new(0),
        }
    }
}

static TASKS: [TaskState; 2] = [const { TaskState::new() }; 2];
static ACTIVE: AtomicUsize = AtomicUsize::new(usize::MAX);
static TEXT_START: AtomicUsize = AtomicUsize::new(0);
static TEXT_END: AtomicUsize = AtomicUsize::new(0);

const fn status(kind: u32, detail: u32) -> u64 {
    ((kind as u64) << 32) | detail as u64
}

fn terminate(frame: &mut UserFrame, value: u64) {
    let id = ACTIVE.swap(usize::MAX, Ordering::Relaxed);
    TASKS[id].grants.store(false, Ordering::Relaxed);
    frame.gpr = [0; 31];
    frame.gpr[0] = value;
    frame.sp = 0;
    frame.elr = (&raw const resume_boot_kernel).addr() as u64;
    frame.spsr = EL1H_MASKED;
}

fn invoke_cap(index: usize, slot: u64, operation: u64) -> ErrorCode {
    let task = &TASKS[index];
    let cap = usize::try_from(slot)
        .ok()
        .and_then(|slot| SLOTS[index].get(slot))
        .filter(|entry| entry.cap_type == CapType::Notification(NotificationId(index as u64 + 1)));
    let Some(cap) = cap.filter(|_| task.grants.load(Ordering::Relaxed)) else {
        task.invalid.fetch_add(1, Ordering::Relaxed);
        return ErrorCode::InvalidCap;
    };
    if operation != CapOp::Signal as u64 {
        return ErrorCode::NotImplemented;
    }
    if !cap.rights.contains(CapRights::WRITE) {
        task.rights.fetch_add(1, Ordering::Relaxed);
        return ErrorCode::CapRightsViolation;
    }
    task.pending.store(true, Ordering::Relaxed);
    task.signals.fetch_add(1, Ordering::Relaxed);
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

    let index = ACTIVE.load(Ordering::Relaxed);
    frame.gpr[0] = match SyscallNumber::from(frame.gpr[8]) {
        SyscallNumber::Invoke => invoke_cap(index, frame.gpr[0], frame.gpr[1]) as u64,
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
            TASKS[index].unknown.fetch_add(1, Ordering::Relaxed);
            ErrorCode::NotImplemented as u64
        }
    };
}

fn launch(image: &InitialImage, index: usize, mode: u64) -> u64 {
    let task = &TASKS[index];
    assert_eq!(ACTIVE.swap(index, Ordering::Relaxed), usize::MAX);
    task.grants.store(mode == 0, Ordering::Relaxed);
    select_task(Some(index), image);
    // SAFETY: The selected root maps a private user stack and the validated
    // immutable entry. This probe uses one active task, IRQs remain masked,
    // and the kernel continuation is identical in all roots.
    let observed = unsafe {
        core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len());
        enter_boot_user(
            image.entry,
            STACK.end,
            mode,
            index as u64 * 2 + 1,
            index as u64 * 2 + 2,
        )
    };
    select_task(None, image);
    assert_eq!(ACTIVE.load(Ordering::Relaxed), usize::MAX);
    assert!(!task.grants.load(Ordering::Relaxed));
    observed
}

pub(super) fn verify_el0(image: &InitialImage) {
    TEXT_START.store(image.executable.start, Ordering::Relaxed);
    TEXT_END.store(image.executable.end, Ordering::Relaxed);
    for (index, task) in TASKS.iter().enumerate() {
        assert_eq!(launch(image, index, 0), status(PROCESS_EXITED, 0));
        assert!(task.pending.swap(false, Ordering::Relaxed));
        assert!(!TASKS[1 - index].pending.load(Ordering::Relaxed));
        assert_eq!(task.signals.load(Ordering::Relaxed), 1);
        assert_eq!(task.rights.load(Ordering::Relaxed), 1);
        assert_eq!(task.invalid.load(Ordering::Relaxed), 2);
        assert_eq!(task.unknown.load(Ordering::Relaxed), 1);
    }
    let _ = writeln!(
        Serial,
        "\nruzt-aarch64: native ELF verified data, denied rights and returned through SVC"
    );
    for index in [0, 1, 0] {
        // Re-enter the bootstrap-owned address space to verify the task's
        // own previous write persisted despite switching away and back.
        assert_eq!(launch(image, index, 2), status(PROCESS_EXITED, 0));
    }
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: two TTBR0 roots kept same-VA pages and grants isolated"
    );
    assert_eq!(launch(image, 0, 1), status(PROCESS_FAULTED, BRK64));
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: native ELF synchronous fault contained in EL1"
    );
}
