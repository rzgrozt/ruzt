//! QEMU test-only launcher: the data disk does not contain the root anchor.
//! trustd uses a private swtpm NV index; the unlock capsule deliberately
//! uses ephemeral test material instead of operating a real credential UI.
use ruzt_abi::{
    cptr_path, CapRights, CapTransferSlot, ErrorCode, IpcMessage, RetypeKind,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_UNTYPED,
};
use ruzt_ipc as ipc;
use zeroize::Zeroizing;

const TABLE: u64 = 58;
const TPM_LOCALITY: u64 = 50;
const REQUEST: u8 = 0;
const REPLY: u8 = 1;
const PUBLISH: u8 = 2;
const CONFIG: u8 = 3;
const PROGRAM: u8 = 4;
const STATUS: u8 = 5;
const MEM: u8 = 6;
const CUSTODY: u8 = 7;
const BROKER_READY: u64 = ruzt_abi::trust::BROKER_READY;
const PCR_MASK: [u8; 3] = if cfg!(feature = "qemu-sealed-uefi-policy-test") {
    [0x90, 2, 0] // SHA-256 firmware/signature/archive measurements: PCR4/7/9.
} else {
    [0, 2, 0] // Explicitly test-only, legacy BIOS PCR9.
};

fn slot(index: u8) -> u64 {
    cptr_path(&[TABLE as u8, index]).unwrap()
}

fn fixture_bytes<const N: usize>(ascii: &str) -> Result<Zeroizing<[u8; N]>, ErrorCode> {
    let ascii = ascii.as_bytes();
    if ascii.len() != N * 2 {
        return Err(ErrorCode::BadMessage);
    }
    let nibble = |x| match x {
        b'0'..=b'9' => Ok(x - b'0'),
        b'a'..=b'f' => Ok(x - b'a' + 10),
        _ => Err(ErrorCode::BadMessage),
    };
    let mut output = Zeroizing::new([0; N]);
    for (i, hex) in ascii.chunks_exact(2).enumerate() {
        output[i] = (nibble(hex[0])? << 4) | nibble(hex[1])?;
    }
    Ok(output)
}

#[cfg(not(feature = "qemu-sealed-tpm-unlock-test"))]
fn provision_custody() -> Result<[u8; 16], ErrorCode> {
    let key =
        fixture_bytes::<80>(option_env!("RUZT_QEMU_TPM_CUSTODY").ok_or(ErrorCode::BadMessage)?)?;
    let volume = key[..16].try_into().map_err(|_| ErrorCode::BadMessage)?;
    ipc::write_frame(slot(CUSTODY), 0, key.as_ref())?;
    Ok(volume)
}

#[cfg(feature = "qemu-sealed-tpm-unlock-test")]
fn provision_custody() -> Result<[u8; 16], ErrorCode> {
    const UNLOCK_REQUEST: u8 = 8;
    const UNLOCK_REPLY: u8 = 9;
    const UNLOCK_PROGRAM: u8 = 10;
    const UNLOCK_STATUS: u8 = 11;
    const UNLOCK_INPUT: u8 = 12;
    const PASS: &[u8] = b"QEMU-only sealed storage passphrase";
    const HANDLE: u32 = 0x8100_0020;
    let header = fixture_bytes::<200>(
        option_env!("RUZT_QEMU_TPM_UNLOCK_HEADER").ok_or(ErrorCode::BadMessage)?,
    )?;
    let volume: [u8; 16] = header[8..24]
        .try_into()
        .map_err(|_| ErrorCode::BadMessage)?;
    for endpoint in [UNLOCK_REQUEST, UNLOCK_REPLY] {
        ipc::retype(ROOTSRV_UNTYPED, slot(endpoint), RetypeKind::Endpoint)?;
    }
    ipc::retype(ROOTSRV_UNTYPED, slot(UNLOCK_INPUT), RetypeKind::Frame)?;
    ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "unlockd", slot(UNLOCK_PROGRAM))?;
    let mut input = Zeroizing::new([0; 4096]);
    input[..8].copy_from_slice(b"RZUNLK01");
    input[8..24].copy_from_slice(&volume);
    input[24] = 1;
    input[25..29].copy_from_slice(&HANDLE.to_le_bytes());
    input[29..32].copy_from_slice(&PCR_MASK);
    input[32..34].copy_from_slice(&(PASS.len() as u16).to_le_bytes());
    input[34..234].copy_from_slice(header.as_ref());
    input[234..234 + PASS.len()].copy_from_slice(PASS);
    ipc::write_frame(slot(UNLOCK_INPUT), 0, input.as_ref())?;
    drop(input);
    let rw = CapRights::READ.union(CapRights::WRITE);
    let mut start = IpcMessage {
        cap_count: 3,
        ..IpcMessage::default()
    };
    for (cap, (cptr, rights)) in start.caps.iter_mut().zip([
        (slot(UNLOCK_REQUEST), CapRights::READ),
        (slot(UNLOCK_REPLY), CapRights::WRITE),
        (slot(UNLOCK_INPUT), rw),
    ]) {
        *cap = CapTransferSlot {
            cptr,
            rights,
            badge: 0,
        };
    }
    ipc::spawn_program(
        slot(UNLOCK_PROGRAM),
        slot(UNLOCK_STATUS),
        &start,
        0,
        ruzt_abi::ROOTSRV_UNLOCK_UNTYPED,
    )?;
    let mut bind = IpcMessage {
        label: 1,
        cap_count: 2,
        ..IpcMessage::default()
    };
    bind.caps[0] = CapTransferSlot {
        cptr: slot(CUSTODY),
        rights: rw,
        badge: 0,
    };
    bind.caps[1] = CapTransferSlot {
        cptr: TPM_LOCALITY,
        rights: rw,
        badge: 0,
    };
    let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(60_000_000_000);
    let result = (|| {
        ipc::send_until(slot(UNLOCK_REQUEST), &bind, deadline)?;
        let notice = ipc::wait_any_until(&[slot(UNLOCK_REPLY), slot(UNLOCK_STATUS)], deadline)?;
        if notice.index != 0
            || notice.kind != ruzt_abi::WAIT_MESSAGE
            || notice.message
                != (IpcMessage {
                    label: 2,
                    ..IpcMessage::default()
                })
        {
            return Err(ErrorCode::CapRightsViolation);
        }
        let reaped = ipc::wait_any_until(&[slot(UNLOCK_STATUS)], deadline)?;
        if reaped.kind != ruzt_abi::WAIT_PROCESS_EXITED {
            return Err(ErrorCode::BadMessage);
        }
        let exit = ipc::wait_process(slot(UNLOCK_STATUS))?;
        if exit.kind != ruzt_abi::PROCESS_EXITED || exit.code != 0 {
            return Err(ErrorCode::BadMessage);
        }
        // Only after exit/reap may the independent broker take the locality.
        ipc::revoke(TPM_LOCALITY)?;
        Ok(volume)
    })();
    let _ = ipc::write_frame(slot(UNLOCK_INPUT), 0, &[0; 4096]);
    let _ = ipc::revoke(slot(UNLOCK_INPUT));
    let _ = ipc::delete(slot(UNLOCK_INPUT));
    if result.is_err() {
        let _ = ipc::write_frame(slot(CUSTODY), 0, &[0; 4096]);
        let _ = ipc::revoke(slot(CUSTODY));
    }
    result
}

fn open_session() -> Result<super::file_service::BrokeredSession, ErrorCode> {
    ipc::create_cnode(ROOTSRV_UNTYPED, TABLE, 4)?;
    for endpoint in [REQUEST, REPLY] {
        ipc::retype(ROOTSRV_UNTYPED, slot(endpoint), RetypeKind::Endpoint)?;
    }
    for record in [PUBLISH, CONFIG, CUSTODY] {
        ipc::retype(ROOTSRV_UNTYPED, slot(record), RetypeKind::Frame)?;
    }
    let volume = provision_custody()?;
    ipc::split_untyped(ROOTSRV_UNTYPED, slot(MEM), 21)?;
    ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "trustd", slot(PROGRAM))?;
    let mut config = [0u8; 23];
    config[..4].copy_from_slice(&0x0150_0020u32.to_le_bytes());
    config[4..7].copy_from_slice(&PCR_MASK);
    config[7..].copy_from_slice(&volume);
    ipc::write_frame(slot(CONFIG), 0, &config)?;
    let rw = CapRights::READ.union(CapRights::WRITE);
    let mut start = IpcMessage {
        cap_count: 4,
        ..IpcMessage::default()
    };
    for (cap, (cptr, rights)) in start.caps.iter_mut().zip([
        (slot(REQUEST), CapRights::READ),
        (slot(REPLY), CapRights::WRITE),
        (slot(PUBLISH), CapRights::READ),
        (TPM_LOCALITY, rw),
    ]) {
        *cap = CapTransferSlot {
            cptr,
            rights,
            badge: 0,
        };
    }
    ipc::spawn_program(slot(PROGRAM), slot(STATUS), &start, 0, slot(MEM))?;
    // The program launch permits only four grants. trustd receives config
    // into slot 4 on its dedicated request endpoint before serving it.
    let mut grant = IpcMessage {
        cap_count: 1,
        ..IpcMessage::default()
    };
    grant.caps[0] = CapTransferSlot {
        cptr: slot(CONFIG),
        rights: CapRights::READ,
        badge: 0,
    };
    let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(7_000_000_000);
    ipc::send_until(slot(REQUEST), &grant, deadline)?;
    let ready = ipc::wait_any_until(&[slot(REPLY), slot(STATUS)], deadline)?;
    if ready.index != 0
        || ready.kind != ruzt_abi::WAIT_MESSAGE
        || ready.message
            != (IpcMessage {
                label: BROKER_READY,
                ..IpcMessage::default()
            })
    {
        return Err(ErrorCode::NotFound);
    }
    Ok(super::file_service::BrokeredSession {
        request: slot(REQUEST),
        reply: slot(REPLY),
        publish: slot(PUBLISH),
        custody: slot(CUSTODY),
        anchored: None,
    })
}

pub(super) fn start() -> Result<(), ErrorCode> {
    let first = open_session()?;
    super::file_service::start_brokered(first)?;
    super::write_line("rootsrv: TPM-backed anchor authorized a fresh filesrv root");
    super::file_service::verify_sealed_volume()?;
    #[cfg(feature = "qemu-sealed-broker-remount-test")]
    {
        // Exactly one explicit reauthentication in the fixture. Real mounts
        // may not reuse the old master or copy it to a long-lived supervisor.
        let retired = super::file_service::retire_brokered_for_controlled_reopen()?;
        close_session()?;
        super::write_line("rootsrv: retired sealed broker reaped; requiring fresh authorization");
        let reopened = open_session()?;
        retired.reopen(reopened)?;
        super::file_service::verify_reopened_brokered()?;
    }
    Ok(())
}

#[cfg(feature = "qemu-sealed-broker-remount-test")]
fn close_session() -> Result<(), ErrorCode> {
    // Withdraw the old single-writer channels first, including any queued
    // reply. If reaping times out, never recycle the TPM locality or custody.
    for endpoint in [REQUEST, REPLY] {
        ipc::revoke(slot(endpoint))?;
        ipc::delete(slot(endpoint))?;
    }
    let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(7_000_000_000);
    let event = ipc::wait_any_until(&[slot(STATUS)], deadline)?;
    if event.kind != ruzt_abi::WAIT_PROCESS_EXITED {
        return Err(ErrorCode::BadMessage);
    }
    ipc::wait_process(slot(STATUS))?;
    ipc::revoke(TPM_LOCALITY)?;
    ipc::revoke(slot(MEM))?;
    for entry in 2..16 {
        match ipc::delete(slot(entry)) {
            Ok(()) | Err(ErrorCode::InvalidCap) => {}
            Err(error) => return Err(error),
        }
    }
    ipc::delete(TABLE)
}
