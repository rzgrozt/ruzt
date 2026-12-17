//! Supervises the volatile filesystem or an explicitly enabled native development volume.

use ruzt_abi::{
    cptr_path, CapRights, CapTransferSlot, ErrorCode, IpcMessage, RetypeKind,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_UNTYPED,
};
use ruzt_fs_client::Client;
use ruzt_fs_protocol::{Operation as Op, Request, Status};

const TABLE: u64 = 47;
const REQUEST: u8 = 0;
const MEMORY: u8 = 1;
const PROGRAM: u8 = 2;
const STATUS: u8 = 3;
const REPLY: u8 = 4;
const FRAME: u8 = 5;
const ROOT: u8 = 6;
#[cfg(feature = "qemu-fs-test")]
const DOCUMENTS: u8 = 7;

fn slot(index: u8) -> u64 {
    cptr_path(&[TABLE as u8, index]).unwrap()
}
fn client() -> Client {
    Client {
        reply: slot(REPLY),
        frame: slot(FRAME),
    }
}

fn initialize() -> Result<(), ErrorCode> {
    ruzt_ipc::create_cnode(ROOTSRV_UNTYPED, TABLE, 5)?;
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "filesrv", slot(PROGRAM))?;
    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, slot(MEMORY), 22)?;
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(REPLY), RetypeKind::Endpoint)?;
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(FRAME), RetypeKind::Frame)?;
    spawn()
}

#[cfg(not(feature = "qemu-sealed-brokered-test"))]
pub(super) fn start() -> Result<(), ErrorCode> {
    initialize()?;
    #[cfg(all(feature = "dev-volume", not(feature = "authorized-storage")))]
    super::block_service::delegate(slot(REQUEST))?;
    #[cfg(feature = "qemu-sealed-normal-test")]
    let root = await_initial_unlock()?;
    #[cfg(not(feature = "qemu-sealed-normal-test"))]
    let root = client().call(slot(REQUEST), Request::new(Op::Root), b"", Some(slot(ROOT)))?;
    assert_eq!(root.response.status, Status::Ok);
    #[cfg(all(feature = "dev-volume", not(feature = "authorized-storage")))]
    super::write_line("rootsrv: supervised native development volume ready");
    #[cfg(feature = "qemu-fs-test")]
    verify()?;
    #[cfg(all(feature = "qemu-volume-test", not(feature = "qemu-sealed-volume-test")))]
    verify_volume()?;
    #[cfg(feature = "qemu-sealed-volume-test")]
    verify_sealed_volume()?;
    #[cfg(any(not(feature = "dev-volume"), feature = "authorized-storage"))]
    super::write_line("rootsrv: supervised volatile native filesystem ready");
    Ok(())
}

#[cfg(all(
    feature = "qemu-sealed-normal-test",
    not(feature = "qemu-sealed-brokered-test")
))]
fn await_initial_unlock() -> Result<ruzt_fs_client::Reply, ErrorCode> {
    // Don't resend Root, reuse grants, or make a retry budget for mutation.
    // The fixture-only notice uses separate process startup authority.
    let ready = slot(14);
    ruzt_ipc::retype(ROOTSRV_UNTYPED, ready, RetypeKind::Endpoint)?;
    let mut grant = IpcMessage {
        cap_count: 1,
        ..IpcMessage::default()
    };
    grant.caps[0] = CapTransferSlot {
        cptr: ready,
        rights: CapRights::WRITE,
        badge: 0,
    };
    let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(60_000_000_000);
    ruzt_ipc::send_until(slot(REQUEST), &grant, deadline)?;
    let event = ruzt_ipc::wait_any_until(&[ready, slot(STATUS)], deadline)?;
    ruzt_ipc::delete(ready)?;
    if event.index != 0
        || event.kind != ruzt_abi::WAIT_MESSAGE
        || event.message != IpcMessage::default()
    {
        return Err(ErrorCode::NotFound);
    }
    client().call(slot(REQUEST), Request::new(Op::Root), b"", Some(slot(ROOT)))
}

#[cfg(feature = "brokered-volume")]
pub(super) struct BrokeredSession {
    /// Restricted sender to this volume's anchor service.
    pub request: u64,
    /// Dedicated response receiver; never reused for a new filesrv mount.
    pub reply: u64,
    /// Private shared commit frame.
    pub publish: u64,
    /// One-shot unlocked master key frame, not a recovery/normal credential.
    pub custody: u64,
    /// Strict mode pins the broker result observed before the handoff.
    pub anchored: Option<ruzt_abi::trust::Commitment>,
}

#[cfg(feature = "brokered-volume")]
pub(super) fn start_brokered(session: BrokeredSession) -> Result<(), ErrorCode> {
    initialize()?;
    bind_brokered(session)
}

#[cfg(feature = "brokered-volume")]
fn bind_brokered(session: BrokeredSession) -> Result<(), ErrorCode> {
    const READY_SLOT: u8 = 28;
    const BIND: u64 = 0x525a_5442_4e44;
    let ready = slot(READY_SLOT);
    ruzt_ipc::retype(ROOTSRV_UNTYPED, ready, RetypeKind::Endpoint)?;
    let launch = (|| {
        super::block_service::delegate_brokered(slot(REQUEST), ready)?;
        let rw = CapRights::READ.union(CapRights::WRITE);
        let mut bind = IpcMessage {
            label: BIND,
            cap_count: 4,
            ..IpcMessage::default()
        };
        if let Some(anchor) = session.anchored {
            bind.length = ruzt_abi::trust::COMMITMENT_BYTES as u16;
            bind.data[..ruzt_abi::trust::COMMITMENT_BYTES].copy_from_slice(&anchor.encode());
        }
        for (cap, (cptr, rights)) in bind.caps.iter_mut().zip([
            (session.request, CapRights::WRITE),
            (session.reply, CapRights::READ),
            (session.publish, rw),
            (session.custody, rw),
        ]) {
            *cap = CapTransferSlot {
                cptr,
                rights,
                badge: 0,
            };
        }
        let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(60_000_000_000);
        ruzt_ipc::send_until(slot(REQUEST), &bind, deadline)?;
        let event = ruzt_ipc::wait_any_until(&[ready, slot(STATUS)], deadline)?;
        if event.index != 0
            || event.kind != ruzt_abi::WAIT_MESSAGE
            || event.message != IpcMessage::default()
        {
            return Err(ErrorCode::NotFound);
        }
        // filesrv already scrubbed the custody frame; this removes any
        // copies left by a participant. It is never used for a second mount.
        ruzt_ipc::revoke(session.custody)?;
        let result = client().call(slot(REQUEST), Request::new(Op::Root), b"", Some(slot(ROOT)))?;
        if result.response.status != Status::Ok {
            return Err(ErrorCode::BadMessage);
        }
        Ok(())
    })();
    let _ = ruzt_ipc::delete(ready);
    if launch.is_err() {
        // No broad transport authority or RAM fallback after a failed mount.
        let _ = ruzt_ipc::revoke(slot(REQUEST));
        let _ = ruzt_ipc::delete(slot(REQUEST));
        let _ = ruzt_ipc::write_frame(session.custody, 0, &[0; 4096]);
        let _ = ruzt_ipc::revoke(session.custody);
    }
    let _ = ruzt_ipc::delete(session.custody);
    launch
}

fn spawn() -> Result<(), ErrorCode> {
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(REQUEST), RetypeKind::Endpoint)?;
    let mut grants = IpcMessage {
        cap_count: 2,
        ..IpcMessage::default()
    };
    grants.caps[0] = CapTransferSlot {
        cptr: slot(REQUEST),
        rights: CapRights::READ
            .union(CapRights::WRITE)
            .union(CapRights::GRANT),
        badge: 0,
    };
    grants.caps[1] = CapTransferSlot {
        cptr: slot(MEMORY),
        rights: CapRights::WRITE,
        badge: 0,
    };
    #[cfg(all(
        feature = "qemu-sealed-normal-test",
        not(feature = "qemu-sealed-brokered-test")
    ))]
    let allocation = ruzt_abi::ROOTSRV_UNLOCK_UNTYPED;
    #[cfg(any(
        not(feature = "qemu-sealed-normal-test"),
        feature = "qemu-sealed-brokered-test"
    ))]
    let allocation = slot(MEMORY);
    let result = ruzt_ipc::spawn_program(slot(PROGRAM), slot(STATUS), &grants, 1, allocation);
    if result.is_err() {
        ruzt_ipc::delete(slot(REQUEST))?;
    }
    result
}

#[cfg(feature = "dev-volume")]
pub(super) fn status_slot() -> u64 {
    slot(STATUS)
}

// Reauthentication is intentionally external. This only fences the retired
// filesrv and resets storage transport; never cache its key or replay an edit.
#[cfg(any(
    feature = "qemu-sealed-broker-remount-test",
    feature = "authorized-storage"
))]
pub(super) struct RetiredBrokeredMount(());

#[cfg(any(
    feature = "qemu-sealed-broker-remount-test",
    feature = "authorized-storage"
))]
pub(super) fn retire_brokered_for_controlled_reopen() -> Result<RetiredBrokeredMount, ErrorCode> {
    retire_after_exit()?;
    super::block_service::reset_for_remount()?;
    Ok(RetiredBrokeredMount(()))
}

#[cfg(any(
    feature = "qemu-sealed-broker-remount-test",
    feature = "authorized-storage"
))]
impl RetiredBrokeredMount {
    pub(super) fn reopen(self, session: BrokeredSession) -> Result<(), ErrorCode> {
        spawn()?;
        bind_brokered(session)
    }
}

#[cfg(feature = "authorized-storage")]
pub(super) fn abort_failed_authorized_start() -> Result<(), ErrorCode> {
    // Neither startup timeout nor a closed old endpoint is sufficient
    // proof of process teardown. Never recycle a still-live broker session.
    match ruzt_ipc::revoke(slot(REQUEST)) {
        Ok(()) => ruzt_ipc::delete(slot(REQUEST))?,
        Err(ErrorCode::InvalidCap) => {}
        Err(error) => return Err(error),
    }
    let until = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(7_000_000_000);
    match ruzt_ipc::wait_any_until(&[slot(STATUS)], until) {
        Ok(event) if event.kind == ruzt_abi::WAIT_PROCESS_EXITED => {
            ruzt_ipc::wait_process(slot(STATUS))?;
            ruzt_ipc::revoke(slot(MEMORY))?;
            ruzt_ipc::delete(slot(STATUS))?;
        }
        // No launch status was installed, or it already failed before spawn.
        Err(ErrorCode::InvalidCap) => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(ErrorCode::BadMessage),
    }
    super::block_service::retire_mount_session()
}

/// Called only after the main wait set observes PROCESS_EXITED. All old
/// client object/edit grants descend from REQUEST and must fail closed.
#[cfg(feature = "dev-volume")]
fn retire_after_exit() -> Result<(), ErrorCode> {
    ruzt_ipc::wait_process(slot(STATUS))?;
    ruzt_ipc::revoke(slot(REQUEST))?;
    ruzt_ipc::revoke(slot(MEMORY))?;
    for old in [REQUEST, STATUS] {
        ruzt_ipc::delete(slot(old))?;
    }
    Ok(())
}

#[cfg(feature = "dev-volume")]
pub(super) fn take_offline_after_exit() -> Result<(), ErrorCode> {
    retire_after_exit()?;
    super::block_service::retire_mount_session()
}

#[cfg(feature = "dev-volume")]
pub(super) fn remount_after_exit() -> Result<(), ErrorCode> {
    retire_after_exit()?;
    super::block_service::reset_for_remount()?;
    if let Err(error) = spawn() {
        let _ = super::block_service::retire_mount_session();
        return Err(error);
    }
    let handshake = super::block_service::delegate(slot(REQUEST)).and_then(|()| {
        let root = client().call(slot(REQUEST), Request::new(Op::Root), b"", Some(slot(ROOT)))?;
        if root.response.status == Status::Ok {
            Ok(())
        } else {
            Err(ErrorCode::BadMessage)
        }
    });
    if let Err(error) = handshake {
        // Revoke even if the new service received grants but never acknowledged
        // the mount. Never recycle its budget before the kernel has reaped it.
        let _ = ruzt_ipc::revoke(slot(REQUEST));
        let _ = ruzt_ipc::delete(slot(REQUEST));
        let _ = super::block_service::retire_mount_session();
        let deadline =
            ruzt_runtime::syscall::monotonic_ns()?.saturating_add(ruzt_abi::block::RPC_TIMEOUT_NS);
        if matches!(ruzt_ipc::wait_any_until(&[slot(STATUS)], deadline),
                    Ok(event) if event.kind == ruzt_abi::WAIT_PROCESS_EXITED)
        {
            ruzt_ipc::wait_process(slot(STATUS))?;
            ruzt_ipc::revoke(slot(MEMORY))?;
            ruzt_ipc::delete(slot(STATUS))?;
        }
        return Err(error);
    }
    #[cfg(all(
        feature = "qemu-remount-test",
        not(feature = "qemu-sealed-volume-test")
    ))]
    verify_replacement()?;
    super::write_line(
        "rootsrv: native filesystem remounted with fresh authority; no edit replayed",
    );
    Ok(())
}

#[cfg(all(
    feature = "qemu-remount-test",
    not(feature = "qemu-sealed-volume-test")
))]
fn verify_replacement() -> Result<(), ErrorCode> {
    const FILE: u8 = 10;
    if ruzt_ipc::send_until(slot(FILE), &IpcMessage::default(), 0) != Err(ErrorCode::InvalidCap) {
        return Err(ErrorCode::BadMessage);
    }
    let reopened = client().call(
        slot(ROOT),
        named(Op::Lookup, b"memo"),
        b"memo",
        Some(slot(FILE)),
    )?;
    verify_saved_document(&reopened)?;
    // This is a new edit against the observed v2, NOT the uncertain request.
    const EDIT: u8 = 11;
    let mut begin = Request::new(Op::Begin);
    begin.expected_version = 2;
    assert_eq!(
        client()
            .call(slot(FILE), begin, b"", Some(slot(EDIT)))?
            .response
            .status,
        Status::Ok
    );
    let mut write = Request::new(Op::Write);
    write.value = 4096;
    write.count = 4;
    assert_eq!(
        client()
            .call(slot(EDIT), write, b"back", None)?
            .response
            .status,
        Status::Ok
    );
    let saved = client().call(slot(EDIT), Request::new(Op::Commit), b"", None)?;
    assert_eq!(
        saved.response.info.map(|i| (i.id.0, i.version, i.bytes)),
        Some((2, 3, 4100))
    );

    super::write_line("rootsrv: stale file grant refused and last acknowledged bytes verified without guest reboot");
    Ok(())
}

#[cfg(any(feature = "qemu-fs-test", feature = "qemu-volume-test"))]
fn named(operation: Op, name: &[u8]) -> Request {
    let mut request = Request::new(operation);
    request.name_len = name.len() as u16;
    request
}

#[cfg(feature = "qemu-fs-test")]
fn verify() -> Result<(), ErrorCode> {
    const PRIVATE: u8 = 8;
    const SECRET: u8 = 9;
    const FILE: u8 = 10;
    const CLIENT_PROGRAM: u8 = 16;
    const CLIENT_MEMORY: u8 = 17;
    const DONE: u8 = 18;
    const CLIENT_STATUS: u8 = 19;
    const STALE: u8 = 20;
    const DEAD_REPLY: u8 = 21;
    #[cfg(not(feature = "dev-volume"))]
    {
        // Do not pretend that a volatile session can retain durable snapshots.
        let request = Request::new(Op::SnapshotNext);
        assert_eq!(
            client()
                .call(slot(REQUEST), request, b"", None)?
                .response
                .status,
            Status::Unavailable
        );
        assert_eq!(
            client()
                .call(slot(ROOT), request, b"", None)?
                .response
                .status,
            Status::Denied
        );
    }
    let mut create = named(Op::Create, b"Documents");
    create.kind = 2;
    let documents = client().call(slot(ROOT), create, b"Documents", Some(slot(DOCUMENTS)))?;
    assert_eq!(documents.response.status, Status::Ok);
    create = named(Op::Create, b"Private");
    create.kind = 2;
    assert_eq!(
        client()
            .call(slot(ROOT), create, b"Private", Some(slot(PRIVATE)))?
            .response
            .status,
        Status::Ok
    );
    create = named(Op::Create, b"secret.txt");
    create.kind = 1;
    assert_eq!(
        client()
            .call(slot(PRIVATE), create, b"secret.txt", Some(slot(SECRET)))?
            .response
            .status,
        Status::Ok
    );
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "fsprobe", slot(CLIENT_PROGRAM))?;
    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, slot(CLIENT_MEMORY), 21)?;
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(DONE), RetypeKind::Endpoint)?;
    let mut grants = IpcMessage {
        cap_count: 3,
        ..IpcMessage::default()
    };
    grants.caps[0] = CapTransferSlot {
        cptr: slot(DOCUMENTS),
        rights: CapRights::WRITE.union(CapRights::GRANT),
        badge: documents.grant.unwrap().badge,
    };
    grants.caps[1] = CapTransferSlot {
        cptr: slot(CLIENT_MEMORY),
        rights: CapRights::WRITE,
        badge: 0,
    };
    grants.caps[2] = CapTransferSlot {
        cptr: slot(DONE),
        rights: CapRights::WRITE,
        badge: 0,
    };
    ruzt_ipc::spawn_program(
        slot(CLIENT_PROGRAM),
        slot(CLIENT_STATUS),
        &grants,
        0,
        slot(CLIENT_MEMORY),
    )?;
    let deadline = ruzt_runtime::syscall::monotonic_ns()? + 10_000_000_000;
    let event = ruzt_ipc::wait_any_until(&[slot(DONE), slot(CLIENT_STATUS)], deadline)?;
    assert_eq!(event.kind, ruzt_abi::WAIT_MESSAGE);
    assert_eq!(event.message.label, 1);
    let status = ruzt_ipc::wait_process(slot(CLIENT_STATUS))?;
    assert_eq!((status.kind, status.code), (ruzt_abi::PROCESS_EXITED, 0));
    ruzt_ipc::revoke(slot(CLIENT_MEMORY))?;
    for temporary in [23, 24] {
        ruzt_ipc::split_untyped(slot(CLIENT_MEMORY), slot(temporary), 20)?;
    }
    for temporary in [23, 24] {
        ruzt_ipc::delete(slot(temporary))?;
    }
    let file = client().call(
        slot(DOCUMENTS),
        named(Op::Lookup, b"renamed.txt"),
        b"renamed.txt",
        Some(slot(FILE)),
    )?;
    assert_eq!(file.response.status, Status::Ok);
    let mut read = Request::new(Op::Read);
    read.count = 10;
    assert_eq!(
        client().call(slot(FILE), read, b"", None)?.response.count,
        10
    );
    let mut data = [0; 10];
    client().read_buffer(&mut data)?;
    assert_eq!(&data, b"first save");
    super::write_line(
        "rootsrv: native document remained in filesrv after its unprivileged client exited",
    );

    // Frame writes validate the entire private source buffer before changing
    // shared RAM, including a source which crosses into an unmapped page.
    const COPY_TEST: u64 = 0x6800_0000;
    ruzt_ipc::map_anonymous(ruzt_abi::PROCESS_ADDRESS_SPACE, COPY_TEST, 1, true)?;
    ruzt_ipc::write_frame(slot(FRAME), 0, b"safe")?;
    // SAFETY: The source is deliberately one byte short of its unmapped next
    // page. CopyFrame must reject the complete input before dereferencing it.
    let status = unsafe {
        ruzt_runtime::syscall::syscall(
            ruzt_abi::SyscallNumber::Invoke,
            slot(FRAME),
            ruzt_abi::CapOp::CopyFrame as u64,
            0,
            COPY_TEST + 4095,
            2,
            1,
        )
    };
    assert_eq!(ErrorCode::from_u64(status), Err(ErrorCode::BadMessage));
    let mut unchanged = [0; 4];
    ruzt_ipc::read_frame(slot(FRAME), 0, &mut unchanged)?;
    assert_eq!(&unchanged, b"safe");
    ruzt_ipc::unmap_anonymous(ruzt_abi::PROCESS_ADDRESS_SPACE, COPY_TEST, 1)?;
    super::write_line("rootsrv: frame copy rejected an unmapped source without a partial write");

    // A client can stop reading its private reply channel. Replies expire and
    // leave no stale message, while the next client still completes a request.
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(DEAD_REPLY), RetypeKind::Endpoint)?;
    let mut begin = Request::new(Op::Begin);
    begin.expected_version = file.response.info.unwrap().version;
    let mut abandoned = begin.message();
    abandoned.caps[0] = CapTransferSlot {
        cptr: slot(DEAD_REPLY),
        rights: CapRights::WRITE.union(CapRights::GRANT),
        badge: 0,
    };
    abandoned.caps[1] = CapTransferSlot {
        cptr: slot(FRAME),
        rights: CapRights::READ.union(CapRights::WRITE),
        badge: 0,
    };
    // Exceed the store's sixteen simultaneous edits without receiving any.
    for _ in 0..17 {
        let deadline = ruzt_runtime::syscall::monotonic_ns()? + 2_000_000_000;
        ruzt_ipc::send_until(slot(FILE), &abandoned, deadline)?;
    }
    assert_eq!(
        client()
            .call(slot(FILE), Request::new(Op::Info), b"", None)?
            .response
            .status,
        Status::Ok
    );
    assert_eq!(
        ruzt_ipc::wait_any_until(&[slot(DEAD_REPLY)], 0),
        Err(ErrorCode::TimedOut)
    );
    super::write_line("rootsrv: stalled filesystem reply expired and another client made progress");

    const EDIT: u8 = 22;
    assert_eq!(
        client()
            .call(slot(FILE), begin, b"", Some(slot(EDIT)))?
            .response
            .status,
        Status::Ok
    );
    let mut write = Request::new(Op::Write);
    write.count = 4;
    assert_eq!(
        client()
            .call(slot(EDIT), write, b"lost", None)?
            .response
            .status,
        Status::Ok
    );
    let mut expire = Request::new(Op::Info).message();
    expire.label = ruzt_fs_protocol::TEST_EXPIRE_EDITS;
    assert_eq!(
        client()
            .exchange(slot(REQUEST), expire, None)?
            .response
            .status,
        Status::Ok
    );
    ruzt_runtime::syscall::sleep_until(ruzt_runtime::syscall::monotonic_ns()? + 150_000_000)?;
    assert_eq!(
        client().call(slot(FILE), read, b"", None)?.response.count,
        10
    );
    client().read_buffer(&mut data)?;
    assert_eq!(&data, b"first save");
    assert!(matches!(
        client().call(slot(EDIT), Request::new(Op::Commit), b"", None),
        Err(ErrorCode::InvalidCap)
    ));
    assert_eq!(
        client()
            .call(slot(FILE), begin, b"", Some(slot(EDIT)))?
            .response
            .status,
        Status::Ok
    );
    assert_eq!(
        client()
            .call(slot(EDIT), Request::new(Op::Abort), b"", None)?
            .response
            .status,
        Status::Ok
    );
    super::write_line(
        "rootsrv: abandoned and expired edits released their grants without publishing changes",
    );

    let deadline = ruzt_runtime::syscall::monotonic_ns()? + 2_000_000_000;
    let mut revoked = Request::new(Op::Info).message();
    revoked.label = ruzt_fs_protocol::TEST_REVOKED_BUFFER;
    revoked.caps[0] = CapTransferSlot {
        cptr: slot(REPLY),
        rights: CapRights::WRITE.union(CapRights::GRANT),
        badge: 0,
    };
    revoked.caps[1] = CapTransferSlot {
        cptr: slot(FRAME),
        rights: CapRights::READ.union(CapRights::WRITE),
        badge: 0,
    };
    ruzt_ipc::send_until(slot(REQUEST), &revoked, deadline)?;
    ruzt_ipc::revoke(slot(FRAME))?;
    let event = ruzt_ipc::wait_any_until(&[slot(REPLY)], deadline)?;
    assert_eq!(
        ruzt_fs_protocol::Response::decode(&event.message)?.status,
        Status::BadRequest
    );
    assert_eq!(
        client()
            .call(slot(FILE), Request::new(Op::Info), b"", None)?
            .response
            .status,
        Status::Ok
    );
    super::write_line(
        "rootsrv: revoked client frame returned a bounded error without crashing filesrv",
    );

    // RAM contents are intentionally volatile in this step. A replacement
    // instance starts empty and all prior document capabilities are revoked.
    let root_badge = file.grant.unwrap().badge;
    ruzt_ipc::mint(slot(FILE), slot(STALE), CapRights::WRITE, root_badge)?;
    let mut exit = revoked;
    exit.label = ruzt_fs_protocol::TEST_EXIT;
    ruzt_ipc::send_until(slot(REQUEST), &exit, deadline)?;
    let status = ruzt_ipc::wait_process(slot(STATUS))?;
    assert_eq!((status.kind, status.code), (ruzt_abi::PROCESS_EXITED, 23));
    ruzt_ipc::revoke(slot(REQUEST))?;
    ruzt_ipc::revoke(slot(MEMORY))?;
    for temporary in [23, 24] {
        ruzt_ipc::split_untyped(slot(MEMORY), slot(temporary), 21)?;
    }
    for temporary in [23, 24] {
        ruzt_ipc::delete(slot(temporary))?;
    }
    for old in [REQUEST, STATUS] {
        ruzt_ipc::delete(slot(old))?;
    }
    spawn()?;
    assert_eq!(
        client()
            .call(slot(REQUEST), Request::new(Op::Root), b"", Some(slot(ROOT)))?
            .response
            .status,
        Status::Ok
    );
    assert_eq!(
        client()
            .call(
                slot(ROOT),
                named(Op::Lookup, b"Documents"),
                b"Documents",
                Some(slot(DOCUMENTS))
            )?
            .response
            .status,
        Status::NotFound
    );
    assert_eq!(
        ruzt_ipc::send_until(slot(STALE), &IpcMessage::default(), 0),
        Err(ErrorCode::InvalidCap)
    );
    super::confirm_console_ready()?;
    super::write_line(
        "rootsrv: volatile filesystem restarted with reclaimed memory and obsolete grants rejected",
    );
    Ok(())
}

#[cfg(all(feature = "qemu-volume-test", not(feature = "qemu-sealed-volume-test")))]
fn verify_volume() -> Result<(), ErrorCode> {
    const FILE: u8 = 10;
    const EDIT: u8 = 11;
    let name = b"memo";
    let lookup = client().call(slot(ROOT), named(Op::Lookup, name), name, Some(slot(FILE)))?;
    if lookup.response.status == Status::NotFound {
        let mut create = named(Op::Create, name);
        create.kind = 1;
        let file = client().call(slot(ROOT), create, name, Some(slot(FILE)))?;
        assert_eq!(file.response.status, Status::Ok);
        let retained = snapshot_generation(Op::SnapshotRetain, 0)?.ok_or(ErrorCode::BadMessage)?;
        assert_eq!(snapshot_generation(Op::SnapshotRetain, 0)?, Some(retained));
        assert_eq!(snapshot_generation(Op::SnapshotNext, 0)?, Some(retained));
        assert_eq!(snapshot_generation(Op::SnapshotNext, retained)?, None);
        assert_eq!(
            client()
                .call(slot(ROOT), Request::new(Op::SnapshotRetain), b"", None)?
                .response
                .status,
            Status::Denied
        );
        assert_eq!(
            client()
                .call(slot(FILE), Request::new(Op::SnapshotNext), b"", None)?
                .response
                .status,
            Status::Denied
        );
        super::write_line(
            "rootsrv: only the volume supervisor retained a snapshot of the empty document",
        );
        let mut begin = Request::new(Op::Begin);
        begin.expected_version = 1;
        assert_eq!(
            client()
                .call(slot(FILE), begin, b"", Some(slot(EDIT)))?
                .response
                .status,
            Status::Ok
        );
        let mut write = Request::new(Op::Write);
        write.count = 4096;
        assert_eq!(
            client()
                .call(slot(EDIT), write, &[0x51; 4096], None)?
                .response
                .status,
            Status::Ok
        );
        write.value = 4096;
        write.count = 4;
        assert_eq!(
            client()
                .call(slot(EDIT), write, b"tail", None)?
                .response
                .status,
            Status::Ok
        );
        let committed = client().call(slot(EDIT), Request::new(Op::Commit), b"", None)?;
        assert_eq!(committed.response.info.unwrap().version, 2);
        super::write_line("rootsrv: RuztFS acknowledged a flushed multi-block document");
        begin.expected_version = 2;
        assert_eq!(
            client()
                .call(slot(FILE), begin, b"", Some(slot(EDIT)))?
                .response
                .status,
            Status::Ok
        );
        write.value = 0;
        assert_eq!(
            client()
                .call(slot(EDIT), write, b"lost", None)?
                .response
                .status,
            Status::Ok
        );
        let mut cut = Request::new(Op::Info).message();
        cut.label = ruzt_fs_protocol::TEST_CUT_AFTER_FLUSH;
        assert_eq!(
            client().exchange(slot(REQUEST), cut, None)?.response.status,
            Status::Ok
        );
        assert!(client()
            .call(slot(EDIT), Request::new(Op::Commit), b"", None)
            .is_err());
        let status = ruzt_ipc::wait_process(slot(STATUS))?;
        assert_eq!((status.kind, status.code), (ruzt_abi::PROCESS_EXITED, 25));
        super::write_line("rootsrv: interrupted save returned no success acknowledgement");
    } else {
        assert_eq!(lookup.response.status, Status::Ok);
        verify_saved_document(&lookup)?;
        let retained = snapshot_generation(Op::SnapshotNext, 0)?.ok_or(ErrorCode::BadMessage)?;
        assert_eq!(snapshot_generation(Op::SnapshotNext, retained)?, None);
        let mut release = Request::new(Op::SnapshotRelease);
        release.value = retained;
        assert_eq!(
            client()
                .call(slot(FILE), release, b"", None)?
                .response
                .status,
            Status::Denied
        );
        assert_eq!(
            client()
                .call(slot(REQUEST), release, b"", None)?
                .response
                .status,
            Status::Ok
        );
        assert_eq!(
            client()
                .call(slot(REQUEST), release, b"", None)?
                .response
                .status,
            Status::NotFound
        );
        assert_eq!(snapshot_generation(Op::SnapshotNext, 0)?, None);
        super::write_line(
            "rootsrv: supervisor released the retained pre-save generation after reboot",
        );
        super::write_line(
            "rootsrv: RuztFS recovered the same document identity, version and bytes after reboot",
        );
    }
    Ok(())
}

#[cfg(all(feature = "qemu-volume-test", not(feature = "qemu-sealed-volume-test")))]
fn snapshot_generation(op: Op, cursor: u64) -> Result<Option<u64>, ErrorCode> {
    let mut request = Request::new(op);
    request.value = cursor;
    let response = client().call(slot(REQUEST), request, b"", None)?.response;
    match response.status {
        Status::Ok => {
            let mut bytes = [0; 8];
            client().read_buffer(&mut bytes)?;
            let generation = u64::from_le_bytes(bytes);
            if generation <= cursor {
                return Err(ErrorCode::BadMessage);
            }
            Ok(Some(generation))
        }
        Status::End if op == Op::SnapshotNext => Ok(None),
        _ => Err(ErrorCode::BadMessage),
    }
}

#[cfg(all(feature = "qemu-volume-test", not(feature = "qemu-sealed-volume-test")))]
fn verify_saved_document(lookup: &ruzt_fs_client::Reply) -> Result<(), ErrorCode> {
    const FILE: u8 = 10;
    let info = lookup.response.info.unwrap();
    assert_eq!((info.id.0, info.version, info.bytes), (2, 2, 4100));
    let mut read = Request::new(Op::Read);
    read.count = 4096;
    assert_eq!(
        client().call(slot(FILE), read, b"", None)?.response.count,
        4096
    );
    let mut data = [0; 4096];
    client().read_buffer(&mut data)?;
    assert!(data.iter().all(|b| *b == 0x51));
    read.value = 4096;
    assert_eq!(
        client().call(slot(FILE), read, b"", None)?.response.count,
        4
    );
    client().read_buffer(&mut data[..4])?;
    assert_eq!(&data[..4], b"tail");
    Ok(())
}

/// Fixture only: prove the ordinary supervisor stops after one recovery.
#[cfg(all(
    feature = "qemu-remount-test",
    not(feature = "qemu-sealed-volume-test")
))]
pub(super) fn stop_replacement() -> Result<(), ErrorCode> {
    let mut request = Request::new(Op::Info).message();
    request.label = ruzt_fs_protocol::TEST_EXIT;
    assert!(client().exchange(slot(REQUEST), request, None).is_err());
    Ok(())
}

#[cfg(feature = "qemu-sealed-volume-test")]
pub(super) fn verify_sealed_volume() -> Result<(), ErrorCode> {
    const PROJECT: u8 = 12;
    const MEMO: u8 = 13;
    const SIDE: u8 = 14;
    const EDIT: u8 = 15;
    let project = b"Private project";
    let memo = b"private-memo.md";
    let side = b"second-note.txt";
    let found = client().call(
        slot(ROOT),
        named(Op::Lookup, project),
        project,
        Some(slot(PROJECT)),
    )?;
    if found.response.status == Status::NotFound {
        let mut create = named(Op::Create, project);
        create.kind = 2;
        assert_eq!(
            client()
                .call(slot(ROOT), create, project, Some(slot(PROJECT)))?
                .response
                .status,
            Status::Ok
        );
        for (name, file_slot) in [(memo.as_slice(), MEMO), (side.as_slice(), SIDE)] {
            let mut create = named(Op::Create, name);
            create.kind = 1;
            assert_eq!(
                client()
                    .call(slot(PROJECT), create, name, Some(slot(file_slot)))?
                    .response
                    .status,
                Status::Ok
            );
        }
        assert_eq!(
            client()
                .call(slot(REQUEST), Request::new(Op::SnapshotRetain), b"", None)?
                .response
                .status,
            Status::Ok
        );
        let mut begin = Request::new(Op::Begin);
        begin.expected_version = 1;
        assert_eq!(
            client()
                .call(slot(MEMO), begin, b"", Some(slot(EDIT)))?
                .response
                .status,
            Status::Ok
        );
        let mut write = Request::new(Op::Write);
        write.count = 4096;
        assert_eq!(
            client()
                .call(slot(EDIT), write, &[0x59; 4096], None)?
                .response
                .status,
            Status::Ok
        );
        write.value = 4096;
        write.count = 4;
        assert_eq!(
            client()
                .call(slot(EDIT), write, b"keep", None)?
                .response
                .status,
            Status::Ok
        );
        let info = client()
            .call(slot(EDIT), Request::new(Op::Commit), b"", None)?
            .response
            .info
            .unwrap();
        assert_eq!((info.id.0, info.version, info.bytes), (3, 2, 4100));
        assert_eq!(
            client()
                .call(slot(SIDE), begin, b"", Some(slot(EDIT)))?
                .response
                .status,
            Status::Ok
        );
        write.value = 0;
        write.count = 15;
        assert_eq!(
            client()
                .call(slot(EDIT), write, b"private note #2", None)?
                .response
                .status,
            Status::Ok
        );
        let info = client()
            .call(slot(EDIT), Request::new(Op::Commit), b"", None)?
            .response
            .info
            .unwrap();
        assert_eq!((info.id.0, info.version, info.bytes), (4, 2, 15));
        super::write_line(
            "rootsrv: two encrypted documents durably acknowledged through native filesystem RPC",
        );
        begin.expected_version = 2;
        assert_eq!(
            client()
                .call(slot(MEMO), begin, b"", Some(slot(EDIT)))?
                .response
                .status,
            Status::Ok
        );
        write.count = 4;
        assert_eq!(
            client()
                .call(slot(EDIT), write, b"lose", None)?
                .response
                .status,
            Status::Ok
        );
        #[cfg(feature = "qemu-strict-storage-reentry-test")]
        {
            let retained_old_root = slot(27);
            ruzt_ipc::move_cap(slot(ROOT), retained_old_root)?;
            let info = client()
                .call(retained_old_root, Request::new(Op::Info), b"", None)?
                .response;
            assert_eq!(info.info.unwrap().id.0, 1);
        }
        let mut arm = Request::new(Op::Info).message();
        arm.label = if cfg!(feature = "qemu-sealed-broker-remount-test") {
            ruzt_fs_protocol::TEST_CUT_AFTER_ANCHOR
        } else {
            ruzt_fs_protocol::TEST_CUT_BEFORE_ANCHOR
        };
        assert_eq!(
            client().exchange(slot(REQUEST), arm, None)?.response.status,
            Status::Ok
        );
        assert!(client()
            .call(slot(EDIT), Request::new(Op::Commit), b"", None)
            .is_err());
        let status = ruzt_ipc::wait_process(slot(STATUS))?;
        let reason = if cfg!(feature = "qemu-sealed-broker-remount-test") {
            38
        } else {
            37
        };
        assert_eq!(
            (status.kind, status.code),
            (ruzt_abi::PROCESS_EXITED, reason)
        );
        #[cfg(feature = "qemu-sealed-broker-remount-test")]
        super::write_line(
            "rootsrv: client saw no success after the TPM durably committed the edit",
        );
        #[cfg(not(feature = "qemu-sealed-broker-remount-test"))]
        super::write_line(
            "rootsrv: no success for sealed commit whose external root was not published",
        );
    } else {
        assert_eq!(found.response.status, Status::Ok);
        for (name, file_slot, expected) in [
            (memo.as_slice(), MEMO, (3, 2, 4100)),
            (side.as_slice(), SIDE, (4, 2, 15)),
        ] {
            let info = client()
                .call(
                    slot(PROJECT),
                    named(Op::Lookup, name),
                    name,
                    Some(slot(file_slot)),
                )?
                .response
                .info
                .unwrap();
            assert_eq!((info.id.0, info.version, info.bytes), expected);
        }
        let mut read = Request::new(Op::Read);
        read.count = 4096;
        assert_eq!(
            client().call(slot(MEMO), read, b"", None)?.response.count,
            4096
        );
        let mut bytes = [0u8; 4096];
        client().read_buffer(&mut bytes)?;
        assert_eq!(bytes, [0x59u8; 4096]);
        read.value = 4096;
        read.count = 4;
        assert_eq!(
            client().call(slot(MEMO), read, b"", None)?.response.count,
            4
        );
        client().read_buffer(&mut bytes[..4])?;
        assert_eq!(&bytes[..4], b"keep");
        read.value = 0;
        read.count = 15;
        assert_eq!(
            client().call(slot(SIDE), read, b"", None)?.response.count,
            15
        );
        client().read_buffer(&mut bytes[..15])?;
        assert_eq!(&bytes[..15], b"private note #2");
        assert_eq!(
            client()
                .call(slot(REQUEST), Request::new(Op::SnapshotNext), b"", None)?
                .response
                .status,
            Status::Ok
        );
        let mut gen = [0u8; 8];
        client().read_buffer(&mut gen)?;
        assert_ne!(u64::from_le_bytes(gen), 0);
        super::write_line("rootsrv: fresh guest reopened encrypted document hierarchy, versions and retained generation");
    }
    Ok(())
}

#[cfg(feature = "qemu-sealed-broker-remount-test")]
pub(super) fn verify_reopened_brokered() -> Result<(), ErrorCode> {
    const PROJECT: u8 = 12;
    const MEMO: u8 = 13;
    const EDIT: u8 = 15;
    assert_eq!(
        ruzt_ipc::send_until(slot(MEMO), &IpcMessage::default(), 0),
        Err(ErrorCode::InvalidCap)
    );
    #[cfg(feature = "qemu-strict-storage-reentry-test")]
    {
        assert_eq!(
            ruzt_ipc::send_until(slot(27), &IpcMessage::default(), 0),
            Err(ErrorCode::InvalidCap)
        );
        super::write_line("rootsrv: old filesystem root capability rejected after strict reentry");
    }
    let project = b"Private project";
    let memo = b"private-memo.md";
    assert_eq!(
        client()
            .call(
                slot(ROOT),
                named(Op::Lookup, project),
                project,
                Some(slot(PROJECT))
            )?
            .response
            .info
            .unwrap()
            .id
            .0,
        2
    );
    let reopened = client()
        .call(
            slot(PROJECT),
            named(Op::Lookup, memo),
            memo,
            Some(slot(MEMO)),
        )?
        .response
        .info
        .unwrap();
    assert_eq!(
        (reopened.id.0, reopened.version, reopened.bytes),
        (3, 3, 4100)
    );
    let mut read = Request::new(Op::Read);
    read.count = 4096;
    let mut decoded = [0; 4096];
    assert_eq!(
        client().call(slot(MEMO), read, b"", None)?.response.count,
        4096
    );
    client().read_buffer(&mut decoded)?;
    assert_eq!(&decoded[..4], b"lose");
    assert_eq!(&decoded[4..], &[0x59; 4092]);
    read.value = 4096;
    read.count = 4;
    assert_eq!(
        client().call(slot(MEMO), read, b"", None)?.response.count,
        4
    );
    client().read_buffer(&mut decoded[..4])?;
    assert_eq!(&decoded[..4], b"keep");
    super::write_line(
        "rootsrv: old grant refused; canonical TPM version 3 verified without replay or reboot",
    );
    let mut begin = Request::new(Op::Begin);
    begin.expected_version = reopened.version;
    assert_eq!(
        client()
            .call(slot(MEMO), begin, b"", Some(slot(EDIT)))?
            .response
            .status,
        Status::Ok
    );
    let mut write = Request::new(Op::Write);
    write.value = 4096;
    write.count = 4;
    assert_eq!(
        client()
            .call(slot(EDIT), write, b"live", None)?
            .response
            .status,
        Status::Ok
    );
    let saved = client()
        .call(slot(EDIT), Request::new(Op::Commit), b"", None)?
        .response
        .info
        .unwrap();
    assert_eq!((saved.id.0, saved.version, saved.bytes), (3, 4, 4100));
    super::write_line(
        "rootsrv: fresh authorization saved independent sealed version 4 in the same boot",
    );
    Ok(())
}
