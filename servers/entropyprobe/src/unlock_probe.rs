use core::num::NonZeroU64;
use ruzt_abi::{
    trust::BOOT_TPM_LOCALITY, CapRights as Rights, CapTransferSlot, IpcMessage, RetypeKind,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_UNLOCK_UNTYPED, ROOTSRV_UNTYPED, WAIT_MESSAGE,
};
use ruzt_runtime::syscall::monotonic_ns;
use ruzt_seal::{MasterKey, Metadata, Position, AUTHORIZED_HANDOFF_BYTES};
use zeroize::Zeroizing;

const INPUT: u64 = 35;
const OUTPUT: u64 = 36;
const REQ: u64 = 37;
const REP: u64 = 38;
const PROG: u64 = 39;
const STATUS: u64 = 40;
const PACKAGE: &[u8; 4096 + 64 + 16 + 20] = include_bytes!(env!("RUZT_UNLOCK_FIXTURE"));

fn check(mode: u8, wrong: bool) -> bool {
    let both = Rights::READ.union(Rights::WRITE);
    for (slot, kind) in [
        (INPUT, RetypeKind::Frame),
        (OUTPUT, RetypeKind::Frame),
        (REQ, RetypeKind::Endpoint),
        (REP, RetypeKind::Endpoint),
    ] {
        ruzt_ipc::retype(ROOTSRV_UNTYPED, slot, kind).unwrap();
    }
    let mut in_frame = Zeroizing::new([0u8; 4096]);
    in_frame.copy_from_slice(&PACKAGE[..4096]);
    if mode == 2 {
        in_frame[24] = 2;
        in_frame[25..32].fill(0);
        in_frame[32..34].copy_from_slice(&64u16.to_le_bytes());
        in_frame[234..].fill(0);
        in_frame[234..298].copy_from_slice(&PACKAGE[4096..4160]);
    }
    if wrong {
        in_frame[234] ^= 1;
    }
    ruzt_ipc::write_frame(INPUT, 0, in_frame.as_ref()).unwrap();
    drop(in_frame);
    let grant = |cptr, rights| CapTransferSlot {
        cptr,
        rights,
        badge: 0,
    };
    let mut spawn = IpcMessage {
        cap_count: 3,
        ..IpcMessage::default()
    };
    spawn.caps[0] = grant(REQ, Rights::READ);
    spawn.caps[1] = grant(REP, Rights::WRITE);
    spawn.caps[2] = grant(INPUT, both);
    ruzt_ipc::spawn_program(PROG, STATUS, &spawn, 3, ROOTSRV_UNLOCK_UNTYPED).unwrap();
    let mut configure = IpcMessage {
        label: 1,
        cap_count: if mode == 1 { 2 } else { 1 },
        ..IpcMessage::default()
    };
    configure.caps[0] = grant(OUTPUT, both);
    if mode == 1 {
        configure.caps[1] = grant(BOOT_TPM_LOCALITY, both);
    }
    let deadline = monotonic_ns().unwrap() + 60_000_000_000;
    ruzt_ipc::send_until(REQ, &configure, deadline).unwrap();
    let response = ruzt_ipc::wait_any_until(&[REP, STATUS], deadline).unwrap();
    assert_eq!(response.kind, WAIT_MESSAGE);
    let exit = ruzt_ipc::wait_process(STATUS).unwrap();
    let granted = response.message.label == 2;
    assert_eq!(exit.code, u32::from(!granted));
    let mut cleared = Zeroizing::new([0; 4096]);
    ruzt_ipc::read_frame(INPUT, 0, cleared.as_mut()).unwrap();
    assert!(cleared.iter().all(|&b| b == 0));
    ruzt_ipc::read_frame(OUTPUT, 0, cleared.as_mut()).unwrap();
    if granted {
        assert!(cleared[AUTHORIZED_HANDOFF_BYTES..].iter().all(|&b| b == 0));
        let master =
            MasterKey::from_authorized_handoff(&mut cleared[..AUTHORIZED_HANDOFF_BYTES]).unwrap();
        let mut record: [u8; 20] = PACKAGE[4176..].try_into().unwrap();
        master
            .open_metadata(
                Metadata::Catalog,
                Position {
                    generation: NonZeroU64::MIN,
                    index: 0,
                },
                PACKAGE[4160..4176].try_into().unwrap(),
                &mut record,
            )
            .unwrap();
        assert_eq!(&record, b"proof-only plaintext");
        ruzt_ipc::write_frame(OUTPUT, 0, cleared.as_ref()).unwrap();
    } else {
        assert_eq!(response.message.label, 3);
        assert!(cleared.iter().all(|&b| b == 0));
    }
    for slot in [INPUT, OUTPUT, REQ, REP, STATUS] {
        ruzt_ipc::delete(slot).unwrap();
    }
    granted
}

pub fn verify() {
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "unlockd", PROG).unwrap();
    if !check(1, false) {
        ruzt_runtime::debug_print(format_args!(
            "unlockprobe: measured normal unlock rejected\n"
        ));
        return;
    }
    assert!(!check(1, true), "wrong passphrase unlocked volume");
    assert!(check(2, false), "independent offline recovery failed");
    ruzt_runtime::debug_print(format_args!(
        "unlockprobe: actual TPM seed, private Argon2id, and recovery verified\n"
    ));
}
