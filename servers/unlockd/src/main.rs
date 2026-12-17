//! One-operation key custody process. No runtime mount sessions or raw TPM forwarding.
#![no_std]
#![no_main]

use ruzt_abi::{
    trust::{self, Enrollment},
    ErrorCode, IpcMessage, PROCESS_ADDRESS_SPACE, WAIT_MESSAGE,
};
use ruzt_runtime::syscall::{exit, monotonic_ns};
use ruzt_seal::{
    Header, MasterKey, NormalKey, RecoveryKey, ScratchBlock, HEADER_BYTES, KDF_BLOCKS,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const REQUEST: u64 = 0;
const REPLY: u64 = 1;
const INPUT: u64 = 2;
const OUTPUT: u64 = 3;
const TPM: u64 = 4;
const ENROLLED: u64 = 5;
const INPUT_BYTES: usize = 4096;
const START: u64 = 1;
const OK: u64 = 2;
const DENIED: u64 = 3;
const NORMAL: u8 = 1;
const RECOVERY: u8 = 2;
const HEADER_OFFSET: usize = 34;
const PAYLOAD: usize = HEADER_OFFSET + HEADER_BYTES;
const TPM_BASE: u64 = 0x6200_0000;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    ruzt_runtime::runtime_init(main)
}

struct PrivateScratch {
    mapped: usize,
}
impl PrivateScratch {
    const BASE: u64 = 0x6800_0000;
    const PAGE: usize = ruzt_abi::FRAME_BYTES;
    const BATCH: usize = 64;
    const PAGES: usize = KDF_BLOCKS * core::mem::size_of::<ScratchBlock>() / Self::PAGE;

    fn new() -> Result<Self, ErrorCode> {
        const _: () =
            assert!(KDF_BLOCKS * core::mem::size_of::<ScratchBlock>() == 64 * 1024 * 1024);
        let mut private = Self { mapped: 0 };
        for _ in (0..Self::PAGES).step_by(Self::BATCH) {
            let addr = Self::BASE + (private.mapped * Self::PAGE) as u64;
            ruzt_ipc::map_anonymous(PROCESS_ADDRESS_SPACE, addr, Self::BATCH, true)?;
            private.mapped += Self::BATCH;
        }
        Ok(private)
    }
    fn blocks(&mut self) -> &mut [ScratchBlock] {
        assert_eq!(self.mapped, Self::PAGES);
        // SAFETY: Each page was privately mapped writable before constructing
        // the slice; the base satisfies the KDF block's alignment. Blocks allow zero.
        unsafe { core::slice::from_raw_parts_mut(Self::BASE as *mut ScratchBlock, KDF_BLOCKS) }
    }
}
impl Drop for PrivateScratch {
    fn drop(&mut self) {
        while self.mapped > 0 {
            self.mapped -= Self::BATCH;
            let addr = Self::BASE + (self.mapped * Self::PAGE) as u64;
            // SAFETY: These exclusively mapped pages were successfully created in new().
            let bytes = unsafe {
                core::slice::from_raw_parts_mut(addr as *mut u8, Self::BATCH * Self::PAGE)
            };
            bytes.zeroize();
            if ruzt_ipc::unmap_anonymous(PROCESS_ADDRESS_SPACE, addr, Self::BATCH).is_err() {
                // Do not publish a key if sensitive virtual-memory cleanup failed.
                exit(1);
            }
        }
    }
}

fn key_from(
    input: &mut [u8; INPUT_BYTES],
    caps: u8,
    enrollment: Option<Enrollment>,
) -> Option<MasterKey> {
    if &input[..8] != b"RZUNLK01" {
        return None;
    }
    let expected: [u8; 16] = input[8..24].try_into().ok()?;
    let mode = input[24];
    let handle = u32::from_le_bytes(input[25..29].try_into().ok()?);
    let pcr: [u8; 3] = input[29..32].try_into().ok()?;
    let len = usize::from(u16::from_le_bytes(input[32..34].try_into().ok()?));
    if len > 1024 || input[PAYLOAD + len..].iter().any(|&b| b != 0) {
        return None;
    }
    if let Some(provisioned) = enrollment {
        let actual_header: [u8; 32] = Sha256::digest(&input[HEADER_OFFSET..PAYLOAD]).into();
        match mode {
            NORMAL if provisioned.authorizes_normal(expected, actual_header, handle, pcr) => (),
            RECOVERY if provisioned.authorizes_recovery(expected, actual_header) => (),
            _ => return None,
        }
    }
    let header = Header::from_bytes(&input[HEADER_OFFSET..PAYLOAD]).ok()?;
    match mode {
        NORMAL
            if caps == 2
                && len != 0
                && (pcr == [0x90, 2, 0]
                    || (cfg!(feature = "fixture-pcr9") && pcr == [0, 2, 0])) =>
        {
            let locality =
                ruzt_tpm2::Locality::acquire(ruzt_driver_sdk::map_mmio(TPM, TPM_BASE, true).ok()?)
                    .ok()?;
            let platform = locality.unseal_platform_seed(handle, pcr).ok()?;
            #[cfg(feature = "fixture-pcr9")]
            ruzt_runtime::debug_print(format_args!(
                "unlockd: TPM policy seed available
"
            ));
            drop(locality);
            ruzt_driver_sdk::unmap_mmio(TPM).ok()?;
            ruzt_ipc::delete(TPM).ok()?;
            let mut private = PrivateScratch::new().ok()?;
            #[cfg(feature = "fixture-pcr9")]
            ruzt_runtime::debug_print(format_args!(
                "unlockd: private Argon2 scratch ready
"
            ));
            let normal = NormalKey::derive(
                expected,
                &input[PAYLOAD..PAYLOAD + len],
                &platform,
                private.blocks(),
            )
            .ok()?;
            #[cfg(feature = "fixture-pcr9")]
            ruzt_runtime::debug_print(format_args!(
                "unlockd: Argon2 derivation complete
"
            ));
            drop(private);
            header.unlock_normal(&normal).ok()
        }
        RECOVERY if caps == 1 && len == 64 && handle == 0 && pcr == [0; 3] => {
            let mut secret = Zeroizing::new([0; 64]);
            secret.copy_from_slice(&input[PAYLOAD..PAYLOAD + len]);
            let recovery = RecoveryKey::from_backup(secret);
            header.unlock_recovery(expected, &recovery).ok()
        }
        _ => None,
    }
}

fn startup(window: u64, capacity: u8) -> Option<IpcMessage> {
    let deadline = monotonic_ns()
        .ok()?
        .saturating_add(trust::BOOT_HANDSHAKE_TIMEOUT_NS);
    let event = ruzt_ipc::wait_any_with_caps_until(&[REQUEST], window, capacity, deadline).ok()?;
    (event.kind == WAIT_MESSAGE).then_some(event.message)
}

fn open_once() -> Option<MasterKey> {
    // Default builds require a separate authorized read-only enrollment frame
    // before accepting an operator credential frame. No inferred settings.
    let enrollment = if cfg!(feature = "fixture-provision") {
        None
    } else {
        let provision = startup(ENROLLED, 1)?;
        if provision.label != trust::BROKER_BIND_ENROLLMENT
            || provision.cap_count != 1
            || provision.length != 0
        {
            return None;
        }
        let mut descriptor = [0u8; trust::ENROLLMENT_BYTES];
        ruzt_ipc::read_frame(ENROLLED, 0, &mut descriptor).ok()?;
        ruzt_ipc::delete(ENROLLED).ok()?;
        Some(Enrollment::decode(&descriptor).ok()?)
    };
    let auth = startup(OUTPUT, 2)?;
    if auth.label != START || auth.length != 0 || !matches!(auth.cap_count, 1 | 2) {
        return None;
    }
    let mut input = Zeroizing::new([0u8; INPUT_BYTES]);
    ruzt_ipc::read_frame(INPUT, 0, input.as_mut()).ok()?;
    // Retire the guest-sharing frame before attempting an expensive or failing unlock.
    // The supervisor must already have handed off exclusive access to the frame's contents.
    ruzt_ipc::write_frame(INPUT, 0, &[0; INPUT_BYTES]).ok()?;
    ruzt_ipc::delete(INPUT).ok()?;
    // An explicitly empty output prevents an old handoff from surviving an unlock failure.
    ruzt_ipc::write_frame(OUTPUT, 0, &[0; INPUT_BYTES]).ok()?;
    key_from(&mut input, auth.cap_count, enrollment)
}

fn main() -> ! {
    let label = if let Some(master) = open_once() {
        let result =
            master.with_authorized_handoff(|bytes| ruzt_ipc::write_frame(OUTPUT, 0, bytes));
        if result.is_ok() {
            OK
        } else {
            DENIED
        }
    } else {
        DENIED
    };
    let now = monotonic_ns().unwrap_or(0);
    let reply = IpcMessage {
        label,
        ..IpcMessage::default()
    };
    let result = ruzt_ipc::send_until(REPLY, &reply, now.saturating_add(2_000_000_000));
    // The supervisor cannot distribute the frame until both the verified success
    // response and a clean process exit have occurred.
    if label != OK || result.is_err() {
        let _ = ruzt_ipc::write_frame(OUTPUT, 0, &[0; INPUT_BYTES]);
        exit(1);
    }
    if ruzt_ipc::delete(OUTPUT).is_err() {
        let _ = ruzt_ipc::write_frame(OUTPUT, 0, &[0; INPUT_BYTES]);
        exit(1);
    }
    exit(0)
}
