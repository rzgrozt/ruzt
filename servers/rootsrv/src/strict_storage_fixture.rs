//! Disposable signed OVMF fixture. This is NOT the production credential
//! input path. The public sidecar is signed offline after measuring the
//! exact boot payload; the pinned key/realm are in that verified payload.
use core::num::NonZeroU64;
use rootsrv::custody::{self, FreshCredentialFrame, UnlockMode};
use ruzt_abi::{trust, ErrorCode};
use ruzt_enrollment::{verify_detached, Scope};

const FRAME_SLOT: u64 = 59;
const ENVELOPE_BYTES: usize = ruzt_enrollment::RECORD_BYTES;
const TEST_PASSPHRASE: &[u8] = b"QEMU-only sealed storage passphrase";

fn public_hex<const N: usize>(ascii: Option<&str>) -> Result<[u8; N], ErrorCode> {
    let ascii = ascii.ok_or(ErrorCode::BadMessage)?.as_bytes();
    if ascii.len() != 2 * N {
        return Err(ErrorCode::BadMessage);
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ErrorCode::BadMessage),
    };
    let mut bytes = [0; N];
    for (target, pair) in bytes.iter_mut().zip(ascii.chunks_exact(2)) {
        *target = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(bytes)
}

pub(super) fn start() -> Result<(), ErrorCode> {
    let pinned = public_hex::<32>(option_env!("RUZT_QEMU_ENROLLMENT_PUBLIC"))?;
    let realm = public_hex::<16>(option_env!("RUZT_QEMU_ENROLLMENT_REALM"))?;
    let header = public_hex::<200>(option_env!("RUZT_QEMU_TPM_UNLOCK_HEADER"))?;
    let volume = header[8..24]
        .try_into()
        .map_err(|_| ErrorCode::BadMessage)?;
    let receiver = Scope {
        realm_id: realm,
        volume_id: volume,
        epoch: NonZeroU64::MIN,
    };
    let offered = super::block_service::read_fixture_enrollment()?;
    if offered[ENVELOPE_BYTES..].iter().any(|&byte| byte != 0) {
        super::write_line("rootsrv: detached enrollment refused before credential or native root");
        return Err(ErrorCode::BadMessage);
    }
    let verified =
        verify_detached(&offered[..ENVELOPE_BYTES], &pinned, receiver).map_err(|_| {
            super::write_line(
                "rootsrv: detached enrollment refused before credential or native root",
            );
            ErrorCode::CapRightsViolation
        })?;
    let enrolled = verified.descriptor();
    let input = FreshCredentialFrame::new(FRAME_SLOT, UnlockMode::Normal)?;
    // Public fixture passphrase is intentionally bound to the test image.
    // The normal launcher has no equivalent input source.
    let mut frame = [0u8; 4096];
    frame[..8].copy_from_slice(b"RZUNLK01");
    frame[8..24].copy_from_slice(&volume);
    frame[24] = 1;
    frame[25..29].copy_from_slice(&enrolled.seed_handle.to_le_bytes());
    frame[29..32].copy_from_slice(&trust::AUTHENTICATED_BOOT_PCRS);
    frame[32..34].copy_from_slice(&(TEST_PASSPHRASE.len() as u16).to_le_bytes());
    frame[34..234].copy_from_slice(&header);
    frame[234..234 + TEST_PASSPHRASE.len()].copy_from_slice(TEST_PASSPHRASE);
    ruzt_ipc::write_frame(input.writer().cptr, 0, &frame)?;
    let mut admitted = custody::authenticate_mount(&verified, input, None)?;
    let (request, reply, publish, custody, anchored) = admitted.take_mount_grants()?.into_parts();
    super::file_service::start_brokered(super::file_service::BrokeredSession {
        request,
        reply,
        publish,
        custody,
        anchored: Some(anchored),
    })?;
    super::write_line(
        "rootsrv: verified enrollment and active TPM commitment authorized sealed filesrv",
    );
    super::file_service::verify_sealed_volume()
}
