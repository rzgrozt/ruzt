use core::num::NonZeroU64;
use ruzt_abi::{
    trust::*, CapRights as Rights, CapTransferSlot, IpcMessage, RetypeKind, ROOTSRV_BOOT_PROGRAMS,
    ROOTSRV_UNTYPED, WAIT_MESSAGE,
};
use ruzt_runtime::syscall::monotonic_ns;

const REQ: u64 = 23;
const REP: u64 = 24;
const FRAME: u64 = 25;
const CONF: u64 = 26;
const PROG: u64 = 27;
const STATUS: u64 = 33;
const MEMORY: u64 = 34;
const VOLUME: [u8; 16] = *b"TIS-NV-test-only"; // public fixture identity, not key material

fn deadline() -> u64 {
    monotonic_ns().unwrap() + 8_000_000_000
}
fn send(label: u64) -> IpcMessage {
    let request = IpcMessage {
        label,
        ..IpcMessage::default()
    };
    ruzt_ipc::send_until(REQ, &request, deadline()).unwrap();
    let got = ruzt_ipc::wait_any_until(&[REP, STATUS], deadline()).unwrap();
    assert_eq!(got.kind, WAIT_MESSAGE);
    assert_eq!(got.message.cap_count, 0);
    got.message
}

pub fn verify() {
    for (slot, kind) in [
        (REQ, RetypeKind::Endpoint),
        (REP, RetypeKind::Endpoint),
        (FRAME, RetypeKind::Frame),
        (CONF, RetypeKind::Frame),
    ] {
        ruzt_ipc::retype(ROOTSRV_UNTYPED, slot, kind).expect("private broker transport");
    }
    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, MEMORY, 22).expect("broker address-space budget");
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "trustd", PROG)
        .expect("resolve trustd program");
    let mut config = [0u8; BROKER_CONFIG_BYTES];
    config[..4].copy_from_slice(&0x0150_0020u32.to_le_bytes());
    config[4..7].copy_from_slice(&[0, 2, 0]);
    config[7..].copy_from_slice(&VOLUME);
    ruzt_ipc::write_frame(CONF, 0, &config).unwrap();
    let mut message = IpcMessage {
        cap_count: 4,
        ..IpcMessage::default()
    };
    for ((cptr, rights), grant) in [
        (REQ, Rights::READ),
        (REP, Rights::WRITE),
        (FRAME, Rights::READ),
        (BOOT_TPM_LOCALITY, Rights::READ.union(Rights::WRITE)),
    ]
    .into_iter()
    .zip(&mut message.caps)
    {
        *grant = CapTransferSlot {
            cptr,
            rights,
            badge: 0,
        };
    }
    ruzt_ipc::spawn_program(PROG, STATUS, &message, 3, MEMORY)
        .expect("spawn broker with its bounded startup authorities");
    let mut configure = IpcMessage {
        label: BROKER_BIND_CONFIG,
        cap_count: 1,
        ..IpcMessage::default()
    };
    configure.caps[0] = CapTransferSlot {
        cptr: CONF,
        rights: Rights::READ,
        badge: 0,
    };
    ruzt_ipc::send_until(REQ, &configure, deadline()).expect("send boot-owned broker config");
    let status = ruzt_ipc::wait_any_until(&[REP, STATUS], deadline())
        .expect("await authenticated NV startup");
    assert_eq!(status.kind, WAIT_MESSAGE);
    assert_eq!(status.message.label, BROKER_READY);

    match decode_anchor_reply(&send(GET_ANCHOR)).unwrap() {
        None => {
            let mut tag = [0; 16];
            ruzt_runtime::syscall::random_bytes(&mut tag).unwrap();
            let next = Commitment {
                volume_id: VOLUME,
                sequence: NonZeroU64::MIN,
                root_tag: tag,
            };
            let publish = Publish {
                expected: None,
                next,
            };
            ruzt_ipc::write_frame(FRAME, 0, &publish.encode()).unwrap();
            assert_eq!(send(PUBLISH_ANCHOR).label, ANCHOR_PUBLISHED);
            assert_eq!(send(PUBLISH_ANCHOR).label, ANCHOR_CONFLICT);
            assert_eq!(decode_anchor_reply(&send(GET_ANCHOR)).unwrap(), Some(next));
            ruzt_runtime::debug_print(format_args!(
                "trustprobe: TPM NV commit and stale CAS rejection verified\n"
            ));
        }
        Some(old) => {
            assert_eq!(old.sequence, NonZeroU64::MIN);
            assert_eq!(old.volume_id, VOLUME);
            ruzt_runtime::debug_print(format_args!(
                "trustprobe: TPM NV committed root recovered after reboot\n"
            ));
        }
    }
    ruzt_runtime::syscall::exit(0)
}
