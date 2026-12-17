//! Only the disposable QEMU fixture uses this simulated provider. It must
//! never be linked into a build that claims a trusted anchor or key custody.
use super::Disk;
use ruzt_abi::ErrorCode;
use ruzt_fs_protocol::Status;
#[cfg(not(feature = "qemu-sealed-normal-test"))]
use ruzt_seal::RecoveryKey;
use ruzt_seal::{Header, HEADER_BYTES};
use ruzt_volume::{
    sealed::{
        fixture::{DiskAnchor, DiskAnchorError, TreeDevice},
        Error, Volume,
    },
    Device, BLOCK_BYTES,
};
use zeroize::Zeroizing;

pub(super) type FixtureVolume = Volume<TreeDevice<Disk>, DiskAnchor<Disk>>;

fn fixture_unlock_bytes() -> Option<Zeroizing<[u8; 112]>> {
    // Empty in ordinary builds; only the QEMU host embeds ephemeral material
    // in this test-only binary. No environment strings are printed.
    let ascii = option_env!("RUZT_SEALED_QEMU_RECOVERY")?.as_bytes();
    if ascii.len() != 224 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut bytes = Zeroizing::new([0; 112]);
    for (dst, hex) in bytes.iter_mut().zip(ascii.chunks_exact(2)) {
        *dst = (nibble(hex[0])? << 4) | nibble(hex[1])?;
    }
    Some(bytes)
}

fn deny() -> ! {
    ruzt_runtime::debug_print(format_args!(
        "filesrv: sealed volume authentication/provisioning failed; no fallback\n"
    ));
    ruzt_runtime::syscall::exit(36);
}

pub(super) fn mount(mut disk: Disk) -> FixtureVolume {
    #[cfg(feature = "qemu-sealed-normal-test")]
    {
        let mut ready = ruzt_abi::IpcMessage::default();
        if ruzt_ipc::recv_with_caps(super::super::REQUEST, &mut ready, 14, 1).is_err()
            || ready.cap_count != 1
            || ready.sender_badge != 0
            || ready.label != 0
            || ready.length != 0
        {
            deny();
        }
    }
    let key_material = fixture_unlock_bytes().unwrap_or_else(|| deny());
    let expected = key_material[..16].try_into().expect("fixture volume ID");
    let mut block = [0; BLOCK_BYTES];
    let header_index = disk.0.checked_sub(2).unwrap_or_else(|| deny());
    if disk.read(header_index, &mut block).is_err() || block[HEADER_BYTES..].iter().any(|&b| b != 0)
    {
        deny();
    }
    let header = Header::from_bytes(&block[..HEADER_BYTES]).unwrap_or_else(|_| deny());
    #[cfg(not(feature = "qemu-sealed-normal-test"))]
    let master = {
        let mut backup = Zeroizing::new([0; 64]);
        backup.copy_from_slice(&key_material[16..80]);
        let recovery = RecoveryKey::from_backup(backup);
        header
            .unlock_recovery(expected, &recovery)
            .unwrap_or_else(|_| deny())
    };
    #[cfg(feature = "qemu-sealed-normal-test")]
    let master = {
        let secret: &[u8; 32] = key_material[80..].try_into().expect("test platform secret");
        let master = super::unlock::normal(
            &header,
            expected,
            b"QEMU-only sealed storage passphrase",
            secret,
        )
        .unwrap_or_else(|_| deny());
        ruzt_runtime::debug_print(format_args!(
            "filesrv: normal unlock authenticated with private 64 MiB Argon2id scratch released\n"
        ));
        master
    };
    drop(key_material);
    let anchor = DiskAnchor::new(disk).unwrap_or_else(|| deny());
    let volume = Volume::mount(TreeDevice(disk), anchor, master).unwrap_or_else(|_| deny());
    ruzt_runtime::debug_print(format_args!(
        "filesrv: encrypted native volume mounted with disposable QEMU trust fixture\n"
    ));
    #[cfg(feature = "qemu-sealed-normal-test")]
    {
        let deadline = ruzt_runtime::syscall::monotonic_ns()
            .unwrap_or_else(|_| deny())
            .saturating_add(2_000_000_000);
        if ruzt_ipc::send_until(14, &ruzt_abi::IpcMessage::default(), deadline).is_err() {
            deny();
        }
        let _ = ruzt_ipc::delete(14);
    }
    volume
}

pub(super) fn classify(error: Error<ErrorCode, DiskAnchorError<ErrorCode>>) -> Status {
    match error {
        Error::Full => Status::NoSpace,
        Error::Memory => Status::NoMemory,
        Error::NotFound => Status::NotFound,
        Error::Dirty => Status::Conflict,
        _ => ruzt_runtime::syscall::exit(24),
    }
}
