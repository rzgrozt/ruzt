use core::num::NonZeroU64;
use ruzt_abi::{
    trust::{self, BOOT_TPM_LOCALITY},
    CapRights as Rights, CapTransferSlot, IpcMessage, RetypeKind, ROOTSRV_BOOT_PROGRAMS,
    ROOTSRV_UNLOCK_UNTYPED, ROOTSRV_UNTYPED, WAIT_MESSAGE,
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
const PACKAGE: &[u8] = include_bytes!(env!("RUZT_UNLOCK_FIXTURE"));

const ENROL: u64 = 41;
const AUTH_END: usize = 4096 + 64 + 16 + 20;

// The one test binary selects either fixture-only or default enrollment cases.
#[allow(dead_code)]
#[derive(Clone, Copy)]
enum Offer {
    Legacy,
    Missing,
    Unsent,
    Bound([u8; trust::ENROLLMENT_BYTES]),
}

fn check(mode: u8, edit: impl FnOnce(&mut [u8; 4096]), offer: Offer, starts: bool) -> bool {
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
    edit(&mut in_frame);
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
        let authority = if matches!(offer, Offer::Legacy) {
            BOOT_TPM_LOCALITY
        } else {
            INPUT
        };
        configure.caps[1] = grant(authority, both);
    }
    let deadline = monotonic_ns().unwrap() + 60_000_000_000;
    if let Offer::Bound(bytes) = offer {
        ruzt_ipc::retype(ROOTSRV_UNTYPED, ENROL, RetypeKind::Frame).unwrap();
        ruzt_ipc::write_frame(ENROL, 0, &bytes).unwrap();
        let mut bind = IpcMessage {
            label: trust::BROKER_BIND_ENROLLMENT,
            cap_count: 1,
            ..IpcMessage::default()
        };
        bind.caps[0] = grant(ENROL, Rights::READ);
        ruzt_ipc::send_until(REQ, &bind, deadline).unwrap();
    }
    if starts || matches!(offer, Offer::Missing) {
        ruzt_ipc::send_until(REQ, &configure, deadline).unwrap();
    }
    let response = ruzt_ipc::wait_any_until(&[REP, STATUS], deadline).unwrap();
    assert_eq!(response.kind, WAIT_MESSAGE);
    let exit = ruzt_ipc::wait_process(STATUS).unwrap();
    let granted = response.message.label == 2;
    assert_eq!(exit.code, u32::from(!granted));
    let mut cleared = Zeroizing::new([0; 4096]);
    ruzt_ipc::read_frame(INPUT, 0, cleared.as_mut()).unwrap();
    if starts {
        assert!(cleared.iter().all(|&b| b == 0));
    } else {
        // Rejected before consuming any credential. The supervisor owns cleanup.
        assert_eq!(&cleared[..8], b"RZUNLK01");
        cleared.fill(0);
        ruzt_ipc::write_frame(INPUT, 0, cleared.as_ref()).unwrap();
    }
    ruzt_ipc::read_frame(OUTPUT, 0, cleared.as_mut()).unwrap();
    if granted {
        assert!(cleared[AUTHORIZED_HANDOFF_BYTES..].iter().all(|&b| b == 0));
        let master =
            MasterKey::from_authorized_handoff(&mut cleared[..AUTHORIZED_HANDOFF_BYTES]).unwrap();
        let mut record: [u8; 20] = PACKAGE[4176..AUTH_END].try_into().unwrap();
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
    if matches!(offer, Offer::Bound(_)) {
        ruzt_ipc::delete(ENROL).unwrap();
    }
    for slot in [INPUT, OUTPUT, REQ, REP, STATUS] {
        ruzt_ipc::delete(slot).unwrap();
    }
    granted
}

#[cfg(feature = "qemu-unlock-broker")]
pub fn verify() {
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "unlockd", PROG).unwrap();
    if !check(1, |_| {}, Offer::Legacy, true) {
        ruzt_runtime::debug_print(format_args!(
            "unlockprobe: measured normal unlock rejected\n"
        ));
        return;
    }
    assert!(
        !check(1, |input| input[234] ^= 1, Offer::Legacy, true),
        "wrong passphrase unlocked volume"
    );
    assert!(
        check(2, |_| {}, Offer::Legacy, true),
        "independent offline recovery failed"
    );
    ruzt_runtime::debug_print(format_args!(
        "unlockprobe: actual TPM seed, private Argon2id, and recovery verified\n"
    ));
}

#[cfg(feature = "qemu-enrolled-unlock")]
pub fn verify_default_enrollment() {
    let descriptor = trust::Enrollment::decode(&PACKAGE[AUTH_END..]).unwrap();
    let bound = Offer::Bound(descriptor.encode());
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "unlockd", PROG).unwrap();
    // Independently delegated default enrollment permits explicit offline recovery.
    assert!(check(2, |_| {}, bound, true));
    assert!(!check(2, |_| {}, Offer::Missing, false));
    assert!(!check(2, |_| {}, Offer::Unsent, false));
    let mut malformed = descriptor.encode();
    malformed[24..28].fill(0);
    assert!(!check(2, |_| {}, Offer::Bound(malformed), false));
    let mut denied = descriptor;
    denied.recovery_permitted = false;
    assert!(!check(2, |_| {}, Offer::Bound(denied.encode()), true));
    assert!(!check(2, |bytes| bytes[38] ^= 1, bound, true)); // wrong wrapped Header
    assert!(!check(2, |bytes| bytes[8] ^= 1, bound, true)); // wrong volume
    assert!(!check(1, |_| {}, bound, true)); // weaker PCR selector; no TPM lease
    assert!(!check(
        1,
        |bytes| {
            bytes[29..32].copy_from_slice(&trust::AUTHENTICATED_BOOT_PCRS);
            bytes[25] ^= 1; // different enrolled TPM object
        },
        bound,
        true
    ));
    verify_broker_rejects_unenrolled_descriptors(descriptor);
    ruzt_runtime::debug_print(format_args!(
        "unlockprobe: default enrollment authorized recovery and refused missing/altered authority
"
    ));
}

#[cfg(feature = "qemu-enrolled-unlock")]
fn verify_broker_rejects_unenrolled_descriptors(descriptor: trust::Enrollment) {
    const PROGRAM: u64 = 42;
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "trustd", PROGRAM).unwrap();
    let mut bytes = descriptor.encode();
    bytes[24..28].fill(0); // out-of-namespace TPM index
    for label in [
        Some(trust::BROKER_BIND_CONFIG),
        Some(trust::BROKER_BIND_ENROLLMENT),
        None,
    ] {
        for (slot, kind) in [
            (REQ, RetypeKind::Endpoint),
            (REP, RetypeKind::Endpoint),
            (ENROL, RetypeKind::Frame),
        ] {
            ruzt_ipc::retype(ROOTSRV_UNTYPED, slot, kind).unwrap();
        }
        let mut boot = IpcMessage {
            cap_count: 2,
            ..IpcMessage::default()
        };
        boot.caps[0] = CapTransferSlot {
            cptr: REQ,
            rights: Rights::READ,
            badge: 0,
        };
        boot.caps[1] = CapTransferSlot {
            cptr: REP,
            rights: Rights::WRITE,
            badge: 0,
        };
        ruzt_ipc::spawn_program(PROGRAM, STATUS, &boot, 3, ROOTSRV_UNLOCK_UNTYPED).unwrap();
        ruzt_ipc::write_frame(ENROL, 0, &bytes).unwrap();
        if let Some(label) = label {
            let mut attempt = IpcMessage {
                label,
                cap_count: 1,
                ..IpcMessage::default()
            };
            attempt.caps[0] = CapTransferSlot {
                cptr: ENROL,
                rights: Rights::READ,
                badge: 0,
            };
            ruzt_ipc::send_until(REQ, &attempt, monotonic_ns().unwrap() + 5_000_000_000).unwrap();
        }
        // Explicit startup config refusal is exit status 2. An attempt to open
        // missing MMIO would panic with exit status 1; no READY can be delivered.
        assert_eq!(ruzt_ipc::wait_process(STATUS).unwrap().code, 2);
        for slot in [REQ, REP, ENROL, STATUS] {
            ruzt_ipc::delete(slot).unwrap();
        }
    }
}
