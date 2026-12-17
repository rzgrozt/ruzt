//! Explicit, non-fixture encrypted custody and broker startup.
//!
//! This library has no default boot hook and never receives passphrases or
//! recovery keys as bytes. A caller must already be an authorized boot
//! supervisor, select the strict service executables from its verified
//! catalog, and explicitly authorize a one-shot operator attempt.
use crate::admission::{self, Floor};
use ruzt_abi::{
    cptr_path,
    trust::{self, Commitment, BROKER_BIND_ENROLLMENT, BROKER_READY},
    CapRights, CapTransferSlot, ErrorCode, IpcMessage, RetypeKind, PROCESS_EXITED,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_UNLOCK_UNTYPED, ROOTSRV_UNTYPED, WAIT_MESSAGE,
    WAIT_PROCESS_EXITED,
};
use ruzt_enrollment::VerifiedEnrollment;
use ruzt_ipc as ipc;
use ruzt_runtime::syscall::monotonic_ns;

const TPM: u64 = trust::BOOT_TPM_LOCALITY;
const TABLE: u8 = 58;
const REQUEST: u8 = 0;
const REPLY: u8 = 1;
const PROGRAM: u8 = 2;
const STATUS: u8 = 3;
const BUDGET: u8 = 4;
const DESCRIPTOR: u8 = 5;
const CUSTODY: u8 = 6;
const PUBLISH: u8 = 7;
const START_UNLOCK: u64 = 1;
const UNLOCK_OK: u64 = 2;
const BACKEND_NS: u64 = 7_000_000_000;
const UNLOCK_NS: u64 = 60_000_000_000;
static ZEROS: [u8; ruzt_abi::FRAME_BYTES] = [0; ruzt_abi::FRAME_BYTES];

fn slot(index: u8) -> u64 {
    cptr_path(&[TABLE, index]).expect("bounded private table")
}
fn rw() -> CapRights {
    CapRights::READ.union(CapRights::WRITE)
}
fn cap(cptr: u64, rights: CapRights) -> CapTransferSlot {
    CapTransferSlot {
        cptr,
        rights,
        badge: 0,
    }
}
fn send(request: &IpcMessage, deadline: u64) -> Result<(), ErrorCode> {
    ipc::send_until(slot(REQUEST), request, deadline)
}
fn deadline(delta: u64) -> Result<u64, ErrorCode> {
    Ok(monotonic_ns()?.saturating_add(delta))
}
fn recv(until: u64) -> Result<IpcMessage, ErrorCode> {
    let reply = ipc::wait_any_until(&[slot(REPLY), slot(STATUS)], until)?;
    if reply.index != 0
        || reply.kind != WAIT_MESSAGE
        || reply.message.flags != 0
        || reply.message.sender_badge != 0
        || reply.message.cap_count != 0
    {
        return Err(ErrorCode::BadMessage);
    }
    Ok(reply.message)
}
fn wait_reaped(until: u64) -> Result<ruzt_abi::ProcessStatus, ErrorCode> {
    let ended = ipc::wait_any_until(&[slot(STATUS)], until)?;
    if ended.kind != WAIT_PROCESS_EXITED {
        return Err(ErrorCode::BadMessage);
    }
    ipc::wait_process(slot(STATUS))
}
fn delete_optional(which: u64) -> Result<(), ErrorCode> {
    match ipc::delete(which) {
        Ok(()) | Err(ErrorCode::InvalidCap) => Ok(()),
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnlockMode {
    Normal,
    Recovery,
}

/// A single blank frame allocated by the supervisor. Any authorized operator
/// gets only an attenuated writer; its descendants are revoked before uptake.
/// The frame is never readable through this interface.
pub struct FreshCredentialFrame {
    cptr: u64,
    mode: UnlockMode,
}
impl FreshCredentialFrame {
    /// Supply a fresh destination outside the launcher's reserved table.
    /// The caller has explicitly authorized this new attempt.
    pub fn new(destination: u64, mode: UnlockMode) -> Result<Self, ErrorCode> {
        if destination == u64::from(TABLE) || (0..8).any(|i| destination == slot(i)) {
            return Err(ErrorCode::InvalidCap);
        }
        ipc::retype(ROOTSRV_UNTYPED, destination, RetypeKind::Frame)?;
        Ok(Self {
            cptr: destination,
            mode,
        })
    }
    /// For a verified local credential provider only, never a public endpoint.
    pub fn writer(&self) -> CapTransferSlot {
        cap(self.cptr, CapRights::WRITE)
    }
    fn take_for_worker(&self) -> Result<CapTransferSlot, ErrorCode> {
        ipc::revoke(self.cptr)?;
        Ok(cap(self.cptr, rw()))
    }
}
impl Drop for FreshCredentialFrame {
    fn drop(&mut self) {
        let _ = ipc::revoke(self.cptr);
        let _ = ipc::write_frame(self.cptr, 0, &ZEROS);
        let _ = ipc::delete(self.cptr);
    }
}

/// Exact identities of the approved one-owner broker connection and custody
/// handoff. Privileged callers may pass only this fresh instance to filesrv.
pub struct AdmittedBroker {
    observed: Floor,
    handed_off: bool,
}
pub struct MountGrants {
    request: u64,
    reply: u64,
    publish: u64,
    custody: u64,
    anchored: Commitment,
}
impl MountGrants {
    pub fn into_parts(self) -> (u64, u64, u64, u64, Commitment) {
        (
            self.request,
            self.reply,
            self.publish,
            self.custody,
            self.anchored,
        )
    }
}
impl AdmittedBroker {
    pub fn observed_commitment(&self) -> Commitment {
        self.observed.commitment()
    }

    pub fn take_mount_grants(&mut self) -> Result<MountGrants, ErrorCode> {
        if self.handed_off {
            return Err(ErrorCode::InvalidCap);
        }
        self.handed_off = true;
        Ok(MountGrants {
            request: slot(REQUEST),
            reply: slot(REPLY),
            publish: slot(PUBLISH),
            custody: slot(CUSTODY),
            anchored: self.observed.commitment(),
        })
    }

    /// Call only after filesrv has exited and all its capabilities were closed.
    /// On failure, the private table is quarantined rather than reused.
    pub fn retire_after_filesrv(self) -> Result<Floor, ErrorCode> {
        close_worker()?;
        close_table()?;
        Ok(self.observed)
    }
}

fn setup_worker(name: &str) -> Result<(), ErrorCode> {
    for ep in [REQUEST, REPLY] {
        ipc::retype(ROOTSRV_UNTYPED, slot(ep), RetypeKind::Endpoint)?;
    }
    ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, name, slot(PROGRAM))
}

fn retire_finished_worker() -> Result<(), ErrorCode> {
    ipc::revoke(TPM)?;
    for index in [REQUEST, REPLY, PROGRAM, STATUS] {
        delete_optional(slot(index))?;
    }
    Ok(())
}

fn close_worker() -> Result<(), ErrorCode> {
    for ep in [REQUEST, REPLY] {
        let cptr = slot(ep);
        match ipc::revoke(cptr) {
            Ok(()) | Err(ErrorCode::InvalidCap) => {}
            Err(e) => return Err(e),
        }
        delete_optional(cptr)?;
    }
    match wait_reaped(deadline(BACKEND_NS)?) {
        Ok(_) | Err(ErrorCode::InvalidCap) => retire_finished_worker(),
        Err(error) => Err(error),
    }
}

fn close_table() -> Result<(), ErrorCode> {
    let custody = slot(CUSTODY);
    match ipc::revoke(custody) {
        Ok(()) => ipc::write_frame(custody, 0, &ZEROS)?,
        Err(ErrorCode::InvalidCap) => {}
        Err(error) => return Err(error),
    }
    for index in 0..8 {
        delete_optional(slot(index))?;
    }
    ipc::delete(u64::from(TABLE))
}

fn descriptor(until: u64) -> Result<(), ErrorCode> {
    let mut message = IpcMessage {
        label: BROKER_BIND_ENROLLMENT,
        cap_count: 1,
        ..IpcMessage::default()
    };
    // The frame is never granted writable and is never edited after creation.
    message.caps[0] = cap(slot(DESCRIPTOR), CapRights::READ);
    send(&message, until)
}

fn unlock(credential: &FreshCredentialFrame) -> Result<(), ErrorCode> {
    setup_worker("unlockd")?;
    let mut startup = IpcMessage {
        cap_count: 3,
        ..IpcMessage::default()
    };
    startup.caps[0] = cap(slot(REQUEST), CapRights::READ);
    startup.caps[1] = cap(slot(REPLY), CapRights::WRITE);
    startup.caps[2] = credential.take_for_worker()?;
    ipc::spawn_program(
        slot(PROGRAM),
        slot(STATUS),
        &startup,
        0,
        ROOTSRV_UNLOCK_UNTYPED,
    )?;
    let until = deadline(UNLOCK_NS)?;
    descriptor(until)?;
    let mut attempt = IpcMessage {
        label: START_UNLOCK,
        cap_count: 1,
        ..IpcMessage::default()
    };
    attempt.caps[0] = cap(slot(CUSTODY), rw());
    if credential.mode == UnlockMode::Normal {
        attempt.cap_count = 2;
        attempt.caps[1] = cap(TPM, rw());
    }
    send(&attempt, until)?;
    if recv(until)?
        != (IpcMessage {
            label: UNLOCK_OK,
            ..IpcMessage::default()
        })
    {
        return Err(ErrorCode::CapRightsViolation);
    }
    let stopped = wait_reaped(until)?;
    if stopped.kind != PROCESS_EXITED || stopped.code != 0 {
        return Err(ErrorCode::CapRightsViolation);
    }
    retire_finished_worker()
}

fn open_anchor(verified: &VerifiedEnrollment, prior: Option<Floor>) -> Result<Floor, ErrorCode> {
    setup_worker("trustd")?;
    ipc::split_untyped(ROOTSRV_UNTYPED, slot(BUDGET), 21)?;
    ipc::retype(ROOTSRV_UNTYPED, slot(PUBLISH), RetypeKind::Frame)?;
    let mut startup = IpcMessage {
        cap_count: 4,
        ..IpcMessage::default()
    };
    startup.caps[0] = cap(slot(REQUEST), CapRights::READ);
    startup.caps[1] = cap(slot(REPLY), CapRights::WRITE);
    startup.caps[2] = cap(slot(PUBLISH), CapRights::READ);
    startup.caps[3] = cap(TPM, rw());
    ipc::spawn_program(slot(PROGRAM), slot(STATUS), &startup, 0, slot(BUDGET))?;
    let until = deadline(BACKEND_NS)?;
    descriptor(until)?;
    if recv(until)?
        != (IpcMessage {
            label: BROKER_READY,
            ..IpcMessage::default()
        })
    {
        return Err(ErrorCode::CapRightsViolation);
    }
    send(
        &IpcMessage {
            label: trust::GET_ANCHOR,
            ..IpcMessage::default()
        },
        until,
    )?;
    let scope = verified.scope();
    let domain = admission::EnrollmentDomain {
        realm: scope.realm_id,
        epoch: scope.epoch,
    };
    admission::admit(verified.descriptor(), domain, &recv(until)?, prior)
}

/// One explicit fresh attempt, with a new capability namespace. No
/// production plaintext fallback, auto-unlock, retry of an edit, mutable
/// descriptor, fixture broker configuration, or automatic provision.
pub fn authenticate_mount(
    verified: &VerifiedEnrollment,
    credential: FreshCredentialFrame,
    prior: Option<Floor>,
) -> Result<AdmittedBroker, ErrorCode> {
    if credential.mode == UnlockMode::Recovery && !verified.descriptor().recovery_permitted {
        return Err(ErrorCode::CapRightsViolation);
    }
    ipc::create_cnode(ROOTSRV_UNTYPED, u64::from(TABLE), 3)?;
    let result = (|| {
        ipc::retype(ROOTSRV_UNTYPED, slot(DESCRIPTOR), RetypeKind::Frame)?;
        ipc::retype(ROOTSRV_UNTYPED, slot(CUSTODY), RetypeKind::Frame)?;
        ipc::write_frame(slot(DESCRIPTOR), 0, verified.descriptor_bytes())?;
        unlock(&credential)?;
        drop(credential);
        let observed = open_anchor(verified, prior)?;
        Ok(AdmittedBroker {
            observed,
            handed_off: false,
        })
    })();
    if result.is_err() {
        // If reap/cleanup fails leave the private table allocated. A later
        // attempt fails instead of stealing a still-owned locality.
        if close_worker().is_ok() {
            let _ = close_table();
        }
    }
    result
}
