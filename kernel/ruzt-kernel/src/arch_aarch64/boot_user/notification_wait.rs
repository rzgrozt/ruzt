//! One bounded cross-address-space wait for the early AArch64 kernel.
//! Architecture-neutral pending/rights behavior is shared via ruzt-cap; this
//! backend owns the EL0 frame, TTBR0 handoff, and one-shot timer.
use super::{
    enter_boot_user, notification, select_task, status, terminate, user_buffer, write_wait_event,
    InitialImage, Serial, UserFrame, ACTIVE, ACTIVE_IMAGE, EL0T_IRQ_ENABLED, EL0T_MASKED, STACK,
};
use crate::aarch64::boot_irq;
use core::{
    fmt::Write,
    sync::atomic::{AtomicBool, Ordering},
};
use ruzt_abi::{CapOp, CapRights, ErrorCode, WaitEvent, PROCESS_EXITED};
use ruzt_cap::{notification_authority, NotificationId, NotificationState, NULL_SLOT};
use spin::Mutex;

pub(super) static ACTIVE_WAIT: AtomicBool = AtomicBool::new(false);

const SHARED: u64 = 3;
const A_READ: u64 = 5;
const B_WRITE: u64 = 6;
const B_OWNER: u64 = 7;
const A_MODE: u64 = 5;
const B_SIGNAL_MODE: u64 = 6;
const B_SPIN_MODE: u64 = 7;
const B_REVOKE_MODE: u64 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wake {
    Signal,
    Expired,
    Revoked,
}

#[derive(Clone, Copy)]
struct Waiter {
    saved: UserFrame,
    output: u64,
    deadline: u64,
}

struct Channel {
    children_live: bool,
    pending: NotificationState,
    waiter: Option<Waiter>,
    ready: Option<Wake>,
    observed: Option<Wake>,
    peer_mode: u64,
}

impl Channel {
    const fn new(peer_mode: u64) -> Self {
        Self {
            children_live: true,
            pending: NotificationState::EMPTY,
            waiter: None,
            ready: None,
            observed: None,
            peer_mode,
        }
    }

    fn authority(&self, task: usize, slot: u64, rights: CapRights) -> Result<(), ErrorCode> {
        let cap = match (task, slot) {
            (0, A_READ) if self.children_live => notification(SHARED, CapRights::READ),
            (1, B_WRITE) if self.children_live => notification(SHARED, CapRights::WRITE),
            (1, B_OWNER) => notification(SHARED, CapRights::GRANT),
            _ => NULL_SLOT,
        };
        let id = notification_authority(cap, rights)?;
        debug_assert_eq!(id, NotificationId(SHARED));
        Ok(())
    }

    fn signal(&mut self) {
        if self.waiter.is_some() && self.ready.is_none() {
            self.ready = Some(Wake::Signal);
        } else {
            self.pending.signal();
        }
    }

    fn revoke(&mut self) {
        self.children_live = false;
        self.pending = NotificationState::EMPTY;
        if self.waiter.is_some() {
            self.ready = Some(Wake::Revoked);
        }
    }
}

static CHANNEL: Mutex<Channel> = Mutex::new(Channel::new(0));

pub(super) fn invoke(task: usize, slot: u64, operation: u64) -> Result<(), ErrorCode> {
    let mut channel = CHANNEL.lock();
    if operation == CapOp::Signal as u64 {
        channel.authority(task, slot, CapRights::WRITE)?;
        channel.signal();
        Ok(())
    } else if operation == CapOp::Revoke as u64 {
        // Only the boot-seeded parent may revoke these two derived grants.
        // No general derivation tree or CNode operation is exposed here.
        channel.authority(task, slot, CapRights::GRANT)?;
        channel.revoke();
        Ok(())
    } else {
        Err(ErrorCode::NotImplemented)
    }
}

/// Some(result) returns in the calling EL0 context. None means the trap
/// frame has been replaced with the second task's launch frame.
pub(super) fn wait(frame: &mut UserFrame) -> Option<Result<(), ErrorCode>> {
    let prepared = (|| {
        let args = &frame.gpr;
        if args[1] != 1 || args[3..=4] != [0; 2] {
            return Err(ErrorCode::NotImplemented);
        }
        let source =
            user_buffer::<false>(args[0], size_of::<u64>()).ok_or(ErrorCode::BadMessage)?;
        let output =
            user_buffer::<true>(args[2], size_of::<WaitEvent>()).ok_or(ErrorCode::BadMessage)?;
        // SAFETY: The address is in the currently selected EL0 mapping with
        // alignment and bounds checked. There are no concurrent mutations.
        let slot = unsafe { (source as *const u64).read() };
        let index = ACTIVE.load(Ordering::Relaxed);
        let mut channel = CHANNEL.lock();
        channel.authority(index, slot, CapRights::READ)?;
        if channel.pending.take() {
            // SAFETY: this fast path still runs in the validating root.
            unsafe { write_wait_event(output) };
            return Ok(None);
        }
        let deadline = args[5];
        let now = boot_irq::monotonic_ns();
        if deadline <= now {
            return Err(ErrorCode::TimedOut);
        }
        // Keep the single boot-only waiter bounded; general ARM scheduling and
        // wait queues remain unsupported.
        if index != 0
            || channel.waiter.is_some()
            || channel.observed.is_some()
            || deadline - now > 1_000_000_000
        {
            return Err(ErrorCode::NotImplemented);
        }
        let ticks = boot_irq::native_deadline_ticks(deadline).ok_or(ErrorCode::BadMessage)?;
        channel.waiter = Some(Waiter {
            saved: *frame,
            output: args[2],
            deadline,
        });
        Ok(Some((channel.peer_mode, ticks)))
    })();
    let (mode, ticks) = match prepared {
        Ok(Some(launch)) => launch,
        Ok(None) => return Some(Ok(())),
        Err(error) => return Some(Err(error)),
    };
    // SAFETY: The boot caller keeps this image live. The original task frame
    // and output VA are retained in supervisor RAM, never in peer registers.
    let image = unsafe { &*ACTIVE_IMAGE };
    select_task(Some(1), image);
    // SAFETY: Task B's private stack is now mapped and will be its new SP_EL0.
    unsafe { core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len()) };
    ACTIVE.store(1, Ordering::Relaxed);
    *frame = UserFrame {
        gpr: [0; 31],
        esr: 0,
        elr: image.entry as u64,
        spsr: EL0T_IRQ_ENABLED,
        sp: STACK.end as u64,
        _padding: 0,
    };
    frame.gpr[0] = mode;
    frame.gpr[1] = B_WRITE;
    frame.gpr[2] = B_OWNER;
    boot_irq::set_timer(ticks);
    None
}

fn wake_waiter(frame: &mut UserFrame, cause: Wake) {
    boot_irq::disable_timer();
    let mut channel = CHANNEL.lock();
    let waiter = channel.waiter.take().expect("blocked notification");
    assert!(channel.observed.replace(cause).is_none());
    let result = match cause {
        Wake::Expired => Err(ErrorCode::TimedOut),
        Wake::Revoked => Err(ErrorCode::InvalidCap),
        Wake::Signal => Ok(()),
    };
    // SAFETY: The waiting task and its immutable image remain live. Restore
    // its translation root before looking at its retained output VA.
    select_task(Some(0), unsafe { &*ACTIVE_IMAGE });
    ACTIVE.store(0, Ordering::Relaxed);
    let result = result.and_then(|()| {
        channel.authority(0, A_READ, CapRights::READ)?;
        let output = user_buffer::<true>(waiter.output, size_of::<WaitEvent>())
            .ok_or(ErrorCode::BadMessage)?;
        // SAFETY: the task root has just been restored and revalidated.
        unsafe { write_wait_event(output) };
        Ok(())
    });
    *frame = waiter.saved;
    frame.gpr[0] = result.map_or_else(ErrorCode::as_u64, |()| ErrorCode::Ok.as_u64());
}

pub(super) fn on_timer(frame: &mut UserFrame) {
    assert_eq!(
        ACTIVE.load(Ordering::Relaxed),
        1,
        "wait deadline must wake while the peer runs"
    );
    let cause = {
        let channel = CHANNEL.lock();
        let waiter = channel.waiter.expect("wait timer without waiter");
        assert!(boot_irq::monotonic_ns() >= waiter.deadline);
        channel.ready.unwrap_or(Wake::Expired)
    };
    wake_waiter(frame, cause);
}

pub(super) fn on_exit(frame: &mut UserFrame, value: u64) {
    if ACTIVE.load(Ordering::Relaxed) == 1 {
        assert_eq!(value, status(PROCESS_EXITED, 0), "notification peer failed");
        let cause = CHANNEL
            .lock()
            .ready
            .expect("peer left before signaling or revoking");
        wake_waiter(frame, cause);
    } else {
        assert!(
            CHANNEL.lock().observed.is_some(),
            "notification wait never woke"
        );
        terminate(frame, value);
    }
}

pub(super) fn verify(image: &InitialImage) {
    for (peer_mode, expected, detail) in [
        (
            B_SIGNAL_MODE,
            Wake::Signal,
            "signal woke A and delivered one event",
        ),
        (
            B_SPIN_MODE,
            Wake::Expired,
            "timer IRQ woke A while B ran; output unchanged",
        ),
        (
            B_REVOKE_MODE,
            Wake::Revoked,
            "revocation woke A with InvalidCap; output unchanged",
        ),
    ] {
        *CHANNEL.lock() = Channel::new(peer_mode);
        assert!(!ACTIVE_WAIT.swap(true, Ordering::Relaxed));
        assert_eq!(ACTIVE.swap(0, Ordering::Relaxed), usize::MAX);
        select_task(Some(0), image);
        // SAFETY: The scoped image and both private context regions stay live
        // through the SVC/IRQ handoffs. The supervisor continuation is saved.
        let exit = unsafe {
            ACTIVE_IMAGE = image;
            core::ptr::write_bytes(STACK.start as *mut u8, 0, STACK.len());
            let exit = enter_boot_user(
                image.entry,
                STACK.end,
                A_MODE,
                A_READ,
                peer_mode,
                EL0T_MASKED,
            );
            ACTIVE_IMAGE = core::ptr::null();
            exit
        };
        select_task(None, image);
        assert!(ACTIVE_WAIT.swap(false, Ordering::Relaxed));
        assert_eq!(ACTIVE.load(Ordering::Relaxed), usize::MAX);
        assert_eq!(
            exit,
            status(PROCESS_EXITED, 0),
            "notification waiter assertion failed"
        );
        let channel = CHANNEL.lock();
        assert_eq!(channel.observed, Some(expected));
        assert!(channel.waiter.is_none());
        assert_eq!(channel.pending, NotificationState::EMPTY);
        if expected == Wake::Expired {
            let _ = writeln!(Serial); // Task B printed its CPU-bound entry marker.
        }
        let _ = writeln!(Serial, "ruzt-aarch64: blocking notification {detail}");
    }
}

pub(super) fn assert_quiescent() {
    assert!(!ACTIVE_WAIT.load(Ordering::Relaxed));
    let channel = CHANNEL.lock();
    assert!(channel.waiter.is_none() && !channel.children_live);
    assert_eq!(channel.pending, NotificationState::EMPTY);
}
