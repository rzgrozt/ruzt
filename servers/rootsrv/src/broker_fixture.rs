//! QEMU test-only launcher: the data disk does not contain the root anchor.
//! trustd uses a private swtpm NV index; the unlock capsule deliberately
//! uses ephemeral test material instead of operating a real credential UI.
use ruzt_abi::{
    cptr_path, CapRights, CapTransferSlot, ErrorCode, IpcMessage, RetypeKind,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_UNTYPED,
};
use ruzt_ipc as ipc;
use zeroize::Zeroizing;

const TABLE: u64 = 57;
const TPM_LOCALITY: u64 = 50;
const REQUEST: u8 = 0;
const REPLY: u8 = 1;
const PUBLISH: u8 = 2;
const CONFIG: u8 = 3;
const PROGRAM: u8 = 4;
const STATUS: u8 = 5;
const MEM: u8 = 6;
const CUSTODY: u8 = 7;
const BROKER_READY: u64 = 9;

fn slot(index: u8) -> u64 {
    cptr_path(&[TABLE as u8, index]).unwrap()
}

fn custody() -> Result<Zeroizing<[u8; 80]>, ErrorCode> {
    let ascii = option_env!("RUZT_QEMU_TPM_CUSTODY")
        .ok_or(ErrorCode::BadMessage)?
        .as_bytes();
    if ascii.len() != 160 {
        return Err(ErrorCode::BadMessage);
    }
    let nibble = |x| match x {
        b'0'..=b'9' => Ok(x - b'0'),
        b'a'..=b'f' => Ok(x - b'a' + 10),
        _ => Err(ErrorCode::BadMessage),
    };
    let mut key = Zeroizing::new([0; 80]);
    for (i, hex) in ascii.chunks_exact(2).enumerate() {
        key[i] = (nibble(hex[0])? << 4) | nibble(hex[1])?;
    }
    Ok(key)
}

pub(super) fn start() -> Result<(), ErrorCode> {
    let key = custody()?;
    ipc::create_cnode(ROOTSRV_UNTYPED, TABLE, 4)?;
    for endpoint in [REQUEST, REPLY] {
        ipc::retype(ROOTSRV_UNTYPED, slot(endpoint), RetypeKind::Endpoint)?;
    }
    for record in [PUBLISH, CONFIG, CUSTODY] {
        ipc::retype(ROOTSRV_UNTYPED, slot(record), RetypeKind::Frame)?;
    }
    ipc::split_untyped(ROOTSRV_UNTYPED, slot(MEM), 21)?;
    ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "trustd", slot(PROGRAM))?;
    let mut config = [0u8; 23];
    config[..4].copy_from_slice(&0x0150_0020u32.to_le_bytes());
    config[4..7].copy_from_slice(&[0, 2, 0]); // SHA256 PCR9 BIOS in this isolated fixture.
    config[7..].copy_from_slice(&key[..16]);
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
    ipc::write_frame(slot(CUSTODY), 0, key.as_ref())?;
    drop(key);
    super::file_service::start_brokered(super::file_service::BrokeredSession {
        request: slot(REQUEST),
        reply: slot(REPLY),
        publish: slot(PUBLISH),
        custody: slot(CUSTODY),
    })?;
    super::write_line("rootsrv: TPM-backed anchor authorized a fresh filesrv root");
    super::file_service::verify_sealed_volume()
}
