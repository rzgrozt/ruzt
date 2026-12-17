//! Not selected by the default launcher. Capability-only entry for a real
//! platform trust broker and a separately authorized one-shot credential.
use super::{
    remote_anchor::{BrokerError, RemoteAnchor, CREDENTIAL_SLOT, FIRST_SLOT},
    Disk,
};
use ruzt_abi::{CapRights, ErrorCode, IpcMessage};
use ruzt_fs_protocol::Status;
use ruzt_seal::{MasterKey, AUTHORIZED_HANDOFF_BYTES};
use ruzt_volume::{
    sealed::{Commitment, Error, Volume},
    BLOCK_BYTES,
};
use zeroize::Zeroizing;

const BIND: u64 = 0x525a_5442_4e44;
pub(super) const READY: u64 = 14;
const HANDOFF_BYTES: usize = AUTHORIZED_HANDOFF_BYTES;

pub(super) type BrokeredVolume = Volume<Disk, RemoteAnchor>;

fn deny() -> ! {
    ruzt_runtime::debug_print(format_args!(
        "filesrv: no authorized sealed volume; refusing disk and plaintext fallback\n"
    ));
    ruzt_runtime::syscall::exit(36);
}
pub(super) fn mount(disk: Disk) -> BrokeredVolume {
    let deadline = ruzt_runtime::syscall::monotonic_ns()
        .unwrap_or_else(|_| deny())
        .saturating_add(30_000_000_000);
    let event =
        ruzt_ipc::wait_any_with_caps_until(&[super::super::REQUEST], FIRST_SLOT, 4, deadline)
            .unwrap_or_else(|_| deny());
    if event.kind != ruzt_abi::WAIT_MESSAGE || event.index != 0 {
        deny();
    }
    let message = event.message;
    if (
        message.label,
        message.cap_count,
        message.flags,
        message.sender_badge,
    ) != (BIND, 4, 0, 0)
    {
        deny();
    }
    let expected = match usize::from(message.length) {
        ruzt_abi::trust::COMMITMENT_BYTES => Some(
            Commitment::from_trusted_bytes(&message.data[..ruzt_abi::trust::COMMITMENT_BYTES])
                .unwrap_or_else(|| deny()),
        ),
        0 if cfg!(feature = "qemu-sealed-brokered-test") => None,
        _ => deny(),
    };
    for (i, (cap, expected)) in message
        .caps
        .iter()
        .zip([
            CapRights::WRITE,
            CapRights::READ,
            CapRights::READ.union(CapRights::WRITE),
            CapRights::READ.union(CapRights::WRITE),
        ])
        .enumerate()
    {
        if cap.cptr != FIRST_SLOT + i as u64 || cap.rights != expected || cap.badge != 0 {
            deny();
        }
    }
    let mut input = Zeroizing::new([0u8; BLOCK_BYTES]);
    let copied = ruzt_ipc::read_frame(CREDENTIAL_SLOT, 0, input.as_mut());
    // Flush all plaintext from the one-shot mapping, even when decoding or
    // authorization will fail. Provisioner retains responsibility for its
    // own private copy and labels the frame for one authenticated recipient.
    let cleared = ruzt_ipc::write_frame(CREDENTIAL_SLOT, 0, &[0; BLOCK_BYTES]);
    let removed = ruzt_ipc::delete(CREDENTIAL_SLOT);
    if copied.is_err()
        || cleared.is_err()
        || removed.is_err()
        || input[HANDOFF_BYTES..].iter().any(|&b| b != 0)
    {
        deny();
    }
    let mut handoff = Zeroizing::new([0; HANDOFF_BYTES]);
    handoff.copy_from_slice(&input[..HANDOFF_BYTES]);
    drop(input);
    let master = MasterKey::from_authorized_handoff(handoff.as_mut()).unwrap_or_else(|_| deny());
    let expect = master.volume_id();
    // Reserve two physical sidecar sectors but never consult either of
    // them as an anchor. The unlock worker already authenticated the header
    // using a separately established expected volume identity and policy.
    let header_block = disk.0.checked_sub(2).unwrap_or_else(|| deny());
    if expected.is_some_and(|root| root.volume_id() != expect) {
        deny();
    }
    let anchor = RemoteAnchor::new(expect, expected);
    let volume = Volume::mount(Disk(header_block), anchor, master).unwrap_or_else(|_| deny());
    ruzt_runtime::debug_print(format_args!(
        "filesrv: sealed native volume verified through an authorized broker\n"
    ));
    let deadline = ruzt_runtime::syscall::monotonic_ns()
        .unwrap_or_else(|_| deny())
        .saturating_add(2_000_000_000);
    if ruzt_ipc::send_until(READY, &IpcMessage::default(), deadline).is_err()
        || ruzt_ipc::delete(READY).is_err()
    {
        deny();
    }
    volume
}

pub(super) fn classify(error: Error<ErrorCode, BrokerError>) -> Status {
    match error {
        Error::Full => Status::NoSpace,
        Error::Memory => Status::NoMemory,
        Error::NotFound => Status::NotFound,
        Error::Dirty => Status::Conflict,
        Error::Anchor(BrokerError::Transport(code)) => {
            ruzt_runtime::debug_print(format_args!(
                "filesrv: private anchor transport failed: {code:?}\n"
            ));
            ruzt_runtime::syscall::exit(24)
        }
        _ => ruzt_runtime::syscall::exit(24),
    }
}
