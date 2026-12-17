//! Initial staged ELF task and its narrowly scoped native EL0 ABI exercise.
//! This is not general process creation, scheduling, or an IPC object table.
use super::bare::{select_task, user_buffer, Serial};
use super::boot_image::{InitialImage, STACK};
use core::{
    arch::{asm, global_asm},
    fmt::Write,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use ruzt_abi::{
    CapOp, CapRights, ErrorCode, SyscallNumber, WaitEvent, PROCESS_EXITED, PROCESS_FAULTED,
    WAIT_NOTIFICATION,
};
use ruzt_cap::{
    notification_authority, CapSlot, CapType, NotificationId, NotificationState, NULL_SLOT,
};
use spin::Mutex;

global_asm!(include_str!("user.S"));

mod notification_wait;

unsafe extern "C" {
    static resume_boot_kernel: u8;
    fn enter_boot_user(
        entry: usize,
        stack: usize,
        mode: u64,
        write: u64,
        read: u64,
        spsr: u64,
    ) -> u64;
}

#[derive(Clone, Copy)]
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
const EL0T_MASKED: u64 = 0x3c0;
const EL0T_IRQ_ENABLED: u64 = 0x340;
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
// Fixture roles, not a general CSpace. The replacement uses new slot
// numbers and a distinct notification object, not task A's bindings.
const BINDINGS: [(u64, u64, u64); 3] = [(1, 2, 1), (3, 4, 2), (8, 9, 4)];
const RETIRE_PROBE: u64 = 9;
const REUSE_PROBE: u64 = 10;
pub(super) const REUSE_MARKER: u64 = u64::from_le_bytes(*b"RZOWNED!");

struct TaskState {
    grants: AtomicBool,
    pending: Mutex<NotificationState>,
    deliveries: AtomicU32,
    empty: AtomicU32,
    signals: AtomicU32,
    rights: AtomicU32,
    invalid: AtomicU32,
    unknown: AtomicU32,
}
impl TaskState {
    const fn new() -> Self {
        Self {
            grants: AtomicBool::new(false),
            pending: Mutex::new(NotificationState::EMPTY),
            deliveries: AtomicU32::new(0),
            empty: AtomicU32::new(0),
            signals: AtomicU32::new(0),
            rights: AtomicU32::new(0),
            invalid: AtomicU32::new(0),
            unknown: AtomicU32::new(0),
        }
    }
}

static TASKS: [TaskState; 3] = [const { TaskState::new() }; 3];
static ACTIVE: AtomicUsize = AtomicUsize::new(usize::MAX);
static TEXT_START: AtomicUsize = AtomicUsize::new(0);
static TEXT_END: AtomicUsize = AtomicUsize::new(0);

const IDLE: usize = 0;
const STARTING: usize = 1;
const A_RUNNING: usize = 2;
const B_RUNNING: usize = 3;
const A_RESUMED: usize = 4;
const COMPLETE: usize = 5;
static RUN: AtomicUsize = AtomicUsize::new(IDLE);
static PEER_MODE: AtomicU64 = AtomicU64::new(0);
static PEER_EXPECTED: AtomicU64 = AtomicU64::new(0);
static mut SAVED_A: Option<UserFrame> = None;
static mut ACTIVE_IMAGE: *const InitialImage = core::ptr::null();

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

fn authority(index: usize, slot: u64, required: CapRights) -> Result<(), ErrorCode> {
    let task = &TASKS[index];
    let (write, read, id) = BINDINGS[index];
    let visible = if !task.grants.load(Ordering::Relaxed) {
        NULL_SLOT
    } else if slot == write {
        notification(id, CapRights::WRITE)
    } else if slot == read {
        notification(id, CapRights::READ)
    } else {
        NULL_SLOT
    };
    match notification_authority(visible, required) {
        Ok(object) if object == NotificationId(id) => Ok(()),
        Err(ErrorCode::CapRightsViolation) => {
            task.rights.fetch_add(1, Ordering::Relaxed);
            Err(ErrorCode::CapRightsViolation)
        }
        _ => {
            task.invalid.fetch_add(1, Ordering::Relaxed);
            Err(ErrorCode::InvalidCap)
        }
    }
}

fn invoke_cap(index: usize, slot: u64, operation: u64) -> Result<(), ErrorCode> {
    if operation != CapOp::Signal as u64 {
        return Err(ErrorCode::NotImplemented);
    }
    authority(index, slot, CapRights::WRITE)?;
    let task = &TASKS[index];
    task.pending.lock().signal();
    task.signals.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn poll_notification(index: usize, args: &[u64; 31]) -> Result<(), ErrorCode> {
    // Only one-source, zero-deadline polling is implemented on this backend.
    // Blocking, other object types, and capability receive windows are not.
    if args[1] != 1 || args[3..=5] != [0; 3] {
        return Err(ErrorCode::NotImplemented);
    }
    let source = user_buffer::<false>(args[0], size_of::<u64>()).ok_or(ErrorCode::BadMessage)?;
    let dest = user_buffer::<true>(args[2], size_of::<WaitEvent>()).ok_or(ErrorCode::BadMessage)?;
    // SAFETY: Validation covered the aligned source in this active EL0 root.
    // IRQs are masked in this handler and no other CPU edits these mappings.
    let slot = unsafe { (source as *const u64).read() };
    authority(index, slot, CapRights::READ)?;
    let task = &TASKS[index];
    if !task.pending.lock().take() {
        task.empty.fetch_add(1, Ordering::Relaxed);
        return Err(ErrorCode::TimedOut);
    }
    // SAFETY: dest was checked in the active root before consuming the signal.
    unsafe { write_wait_event(dest) };
    task.deliveries.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// # Safety
/// The active root must grant writable EL0 access to the full event buffer.
unsafe fn write_wait_event(dest: usize) {
    // A zeroed wire buffer contains no implicit Rust struct padding or
    // supervisor memory. Only the notification kind and index are meaningful.
    let mut event = [0u8; size_of::<WaitEvent>()];
    let kind = core::mem::offset_of!(WaitEvent, kind);
    event[kind..kind + 8].copy_from_slice(&WAIT_NOTIFICATION.to_le_bytes());
    // SAFETY: All destination pages were validated writable at EL0 before
    // consuming the event, with no intervening mapping or root changes.
    unsafe { core::ptr::copy_nonoverlapping(event.as_ptr(), dest as *mut u8, event.len()) };
}

fn read_monotonic(output: u64) -> Result<(), ErrorCode> {
    let output = user_buffer::<true>(output, size_of::<u64>()).ok_or(ErrorCode::BadMessage)?;
    // SAFETY: The active user root grants an aligned, writable u64 and no
    // other thread can change that mapping during the syscall.
    unsafe { (output as *mut u64).write(super::boot_irq::monotonic_ns()) };
    Ok(())
}

fn user_timer_irq(frame: &mut UserFrame) {
    if !super::boot_irq::finish_timer_irq() {
        return;
    }
    if notification_wait::ACTIVE_WAIT.load(Ordering::Relaxed) {
        notification_wait::on_timer(frame);
        return;
    }
    assert_eq!(frame.spsr & 0xf, 0);
    assert_eq!(ACTIVE.load(Ordering::Relaxed), 0);
    assert_eq!(RUN.swap(B_RUNNING, Ordering::Relaxed), A_RUNNING);
    // SAFETY: The single-CPU backend enters both vector paths with IRQs
    // masked. It holds the original image below its current kernel stack,
    // and only this initial handoff writes SAVED_A before B's return.
    unsafe {
        SAVED_A = Some(*frame);
        let image = &*ACTIVE_IMAGE;
        select_task(Some(1), image);
        core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len());
        ACTIVE.store(1, Ordering::Relaxed);
        *frame = UserFrame {
            gpr: [0; 31],
            esr: 0,
            elr: image.entry as u64,
            spsr: EL0T_MASKED,
            sp: STACK.end as u64,
            _padding: 0,
        };
        frame.gpr[0] = PEER_MODE.load(Ordering::Relaxed);
    }
}

fn complete_boot_user(frame: &mut UserFrame, value: u64) {
    if notification_wait::ACTIVE_WAIT.load(Ordering::Relaxed) {
        notification_wait::on_exit(frame, value);
        return;
    }
    match RUN.load(Ordering::Relaxed) {
        B_RUNNING => {
            assert_eq!(ACTIVE.load(Ordering::Relaxed), 1);
            assert_eq!(value, PEER_EXPECTED.load(Ordering::Relaxed));
            // SAFETY: The IRQ handoff initialized the saved frame and the
            // active image remains live on the kernel continuation stack.
            unsafe {
                let saved = (&raw mut SAVED_A)
                    .replace(None)
                    .expect("CPU-bound task frame");
                select_task(Some(0), &*ACTIVE_IMAGE);
                ACTIVE.store(0, Ordering::Relaxed);
                *frame = saved;
            }
            RUN.store(A_RESUMED, Ordering::Relaxed);
        }
        A_RESUMED => {
            assert_eq!(ACTIVE.load(Ordering::Relaxed), 0);
            RUN.store(COMPLETE, Ordering::Relaxed);
            terminate(frame, value);
        }
        _ => terminate(frame, value),
    }
}

#[unsafe(no_mangle)]
extern "C" fn boot_el0_dispatch(frame: &mut UserFrame, irq: u64) {
    if irq != 0 {
        user_timer_irq(frame);
        return;
    }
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
        complete_boot_user(frame, status(PROCESS_FAULTED, syndrome));
        return;
    }

    let index = ACTIVE.load(Ordering::Relaxed);
    let number = SyscallNumber::from(frame.gpr[8]);
    let notification_wait = notification_wait::ACTIVE_WAIT.load(Ordering::Relaxed);
    if number == SyscallNumber::WaitAnyUntil && notification_wait {
        if let Some(result) = notification_wait::wait(frame) {
            frame.gpr[0] = result.map_or_else(ErrorCode::as_u64, |()| ErrorCode::Ok.as_u64());
        }
        return;
    }
    frame.gpr[0] = match number {
        SyscallNumber::Invoke if notification_wait => {
            notification_wait::invoke(index, frame.gpr[0], frame.gpr[1])
                .map_or_else(ErrorCode::as_u64, |()| ErrorCode::Ok.as_u64())
        }
        SyscallNumber::MonotonicTime => {
            read_monotonic(frame.gpr[0]).map_or_else(ErrorCode::as_u64, |()| ErrorCode::Ok.as_u64())
        }
        SyscallNumber::Invoke => invoke_cap(index, frame.gpr[0], frame.gpr[1])
            .map_or_else(ErrorCode::as_u64, |()| ErrorCode::Ok.as_u64()),
        SyscallNumber::WaitAnyUntil => poll_notification(index, &frame.gpr)
            .map_or_else(ErrorCode::as_u64, |()| ErrorCode::Ok.as_u64()),
        SyscallNumber::DebugPutChar => match u8::try_from(frame.gpr[0]) {
            Ok(byte) if byte.is_ascii_graphic() || byte == b' ' => {
                let _ = Serial.write_char(char::from(byte));
                if byte == b'A' && RUN.load(Ordering::Relaxed) == STARTING && index == 0 {
                    RUN.store(A_RUNNING, Ordering::Relaxed);
                    super::boot_irq::arm_user_slice();
                }
                ErrorCode::Ok as u64
            }
            _ => ErrorCode::BadMessage as u64,
        },
        SyscallNumber::Exit => {
            let result = u32::try_from(frame.gpr[0]).map_or_else(
                |_| status(PROCESS_FAULTED, SVC64),
                |code| status(PROCESS_EXITED, code),
            );
            complete_boot_user(frame, result);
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
    assert_eq!(ACTIVE.load(Ordering::Relaxed), usize::MAX);
    select_task(Some(index), image);
    ACTIVE.store(index, Ordering::Relaxed);
    task.grants.store(
        matches!(mode, 0 | RETIRE_PROBE | REUSE_PROBE),
        Ordering::Relaxed,
    );
    let (write, read, _) = BINDINGS[index];
    // SAFETY: The selected root maps a private user stack and the validated
    // immutable entry. This probe uses one active task, IRQs remain masked,
    // and the kernel continuation is identical in all roots.
    let observed = unsafe {
        core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len());
        enter_boot_user(image.entry, STACK.end, mode, write, read, EL0T_MASKED)
    };
    select_task(None, image);
    assert_eq!(ACTIVE.load(Ordering::Relaxed), usize::MAX);
    assert!(!task.grants.load(Ordering::Relaxed));
    observed
}

pub(super) fn verify_el0(image: &InitialImage) {
    TEXT_START.store(image.executable.start, Ordering::Relaxed);
    TEXT_END.store(image.executable.end, Ordering::Relaxed);
    for (index, task) in TASKS[..2].iter().enumerate() {
        assert_eq!(launch(image, index, 0), status(PROCESS_EXITED, 0));
        assert_eq!(*task.pending.lock(), NotificationState::EMPTY);
        assert_eq!(*TASKS[1 - index].pending.lock(), NotificationState::EMPTY);
        assert_eq!(task.signals.load(Ordering::Relaxed), 2);
        assert_eq!(task.deliveries.load(Ordering::Relaxed), 1);
        assert_eq!(task.empty.load(Ordering::Relaxed), 1);
        assert_eq!(task.rights.load(Ordering::Relaxed), 2);
        assert_eq!(task.invalid.load(Ordering::Relaxed), 2);
        assert_eq!(task.unknown.load(Ordering::Relaxed), 1);
    }
    let _ = writeln!(
        Serial,
        "\nruzt-aarch64: native ELF verified data, denied rights and returned through SVC"
    );
    let _ = writeln!(Serial, "ruzt-aarch64: shared notification coalesced once; bad buffers and rights preserved pending state");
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

pub(super) fn verify_preemption(image: &InitialImage) {
    run_preemption(image, 4, status(PROCESS_EXITED, 0));
    let _ = writeln!(
        Serial,
        "\nruzt-aarch64: EL0 timer preempted one ELF, ran its peer, and restored the saved task"
    );
    run_preemption(image, 1, status(PROCESS_FAULTED, BRK64));
    let _ = writeln!(
        Serial,
        "\nruzt-aarch64: preempted ELF resumed after its peer faulted"
    );
}

fn run_preemption(image: &InitialImage, peer_mode: u64, expected_peer: u64) {
    PEER_MODE.store(peer_mode, Ordering::Relaxed);
    PEER_EXPECTED.store(expected_peer, Ordering::Relaxed);
    assert_eq!(ACTIVE.swap(0, Ordering::Relaxed), usize::MAX);
    assert_eq!(RUN.swap(STARTING, Ordering::Relaxed), IDLE);
    select_task(Some(0), image);
    let old_cntkctl: u64;
    // SAFETY: This is the single bootstrap CPU. Previous EL0 counter access
    // is restored at the end. The kernel continuation and both user images
    // have live, validated mappings while the two tasks execute.
    let observed = unsafe {
        ACTIVE_IMAGE = image;
        asm!("mrs {old}, cntkctl_el1", old = out(reg) old_cntkctl, options(nostack));
        asm!("msr cntkctl_el1, {allow}", "isb", allow = in(reg) old_cntkctl | (1 << 1),
             options(nostack));
        core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len());
        let result = enter_boot_user(
            image.entry,
            STACK.end,
            3,
            super::boot_irq::frequency() / 20,
            0,
            EL0T_IRQ_ENABLED,
        );
        asm!("msr cntkctl_el1, {old}", "isb", old = in(reg) old_cntkctl, options(nostack));
        ACTIVE_IMAGE = core::ptr::null();
        result
    };
    select_task(None, image);
    assert_eq!(observed, status(PROCESS_EXITED, 0));
    assert_eq!(RUN.swap(IDLE, Ordering::Relaxed), COMPLETE);
    assert_eq!(ACTIVE.load(Ordering::Relaxed), usize::MAX);
}

pub(super) fn verify_wait_lifecycle(image: &InitialImage) {
    notification_wait::verify(image);
}

pub(super) fn retire_reuse_probe(image: &InitialImage, index: usize) {
    assert_eq!(
        launch(image, index, RETIRE_PROBE),
        status(PROCESS_EXITED, 0)
    );
    assert_eq!(ACTIVE.load(Ordering::Relaxed), usize::MAX);
    assert_eq!(RUN.load(Ordering::Relaxed), IDLE);
    // SAFETY: Both bounded handoff paths have ended. The boot CPU owns these
    // records and no asynchronous EL0 vector can run during teardown.
    unsafe {
        assert!((&raw const SAVED_A).read().is_none());
        assert!((&raw const ACTIVE_IMAGE).read().is_null());
    }
    notification_wait::assert_quiescent();
    let task = &TASKS[index];
    assert!(
        !task.grants.load(Ordering::Relaxed),
        "exit revokes private grants"
    );
    let mut pending = task.pending.lock();
    assert_ne!(
        *pending,
        NotificationState::EMPTY,
        "probe left a pending event"
    );
    *pending = NotificationState::EMPTY;
}

pub(super) fn verify_reused_probe(image: &InitialImage, index: usize) {
    let task = &TASKS[index];
    assert!(!task.grants.load(Ordering::Relaxed));
    assert_eq!(*task.pending.lock(), NotificationState::EMPTY);
    assert_eq!(launch(image, index, REUSE_PROBE), status(PROCESS_EXITED, 0));
    assert_eq!(task.signals.load(Ordering::Relaxed), 1);
    assert_eq!(task.deliveries.load(Ordering::Relaxed), 1);
    assert_eq!(task.empty.load(Ordering::Relaxed), 1);
    assert_eq!(task.invalid.load(Ordering::Relaxed), 3);
    assert_eq!(*task.pending.lock(), NotificationState::EMPTY);
    // Its peer keeps the same virtual addresses but neither its lease nor
    // its own previous data was touched during retirement and reuse.
    assert_eq!(launch(image, 1, 2), status(PROCESS_EXITED, 0));
}
