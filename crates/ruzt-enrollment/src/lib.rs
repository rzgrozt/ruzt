//! Detached signed enrollment verification for the authenticated boot supervisor.
//! This crate does not read boot media, create capabilities, unlock a key or write a TPM.
#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU64;
use ed25519_dalek::{Signature, VerifyingKey};
use ruzt_abi::trust::{Enrollment, ENROLLMENT_BYTES};

const MAGIC: &[u8; 8] = b"RZENV001";
const DESCRIPTOR_OFFSET: usize = 32;
/// Ed25519 verifying key, in canonical 32-byte compressed encoding.
pub const VERIFYING_KEY_BYTES: usize = 32;
/// Pure Ed25519 signature size.
pub const SIGNATURE_BYTES: usize = 64;
/// Exactly the bytes signed with Pure Ed25519 (not prehashed).
pub const SIGNED_BYTES: usize = DESCRIPTOR_OFFSET + ENROLLMENT_BYTES;
/// Complete fixed-size detached envelope including the signature.
pub const RECORD_BYTES: usize = SIGNED_BYTES + SIGNATURE_BYTES;

/// Obtain from independent authenticated boot/administrative state, not from
/// the storage sidecar. Exact expected epoch permits idempotent cold boots
/// but refuses a valid historical record after an independently pinned update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Deployment boundary, chosen during trusted provisioning.
    pub realm_id: [u8; 16],
    /// Expected volume identity.
    pub volume_id: [u8; 16],
    /// Expected enrollment epoch.
    pub epoch: NonZeroU64,
}

/// Refusal has no implicit fallback to unsigned enrollment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Truncated, oversized or incompatible fixed-width envelope.
    Format,
    /// Invalid length, invalid point, or weak pinned public verification key.
    Key,
    /// Signature was not accepted by strict Ed25519 verification.
    Signature,
    /// Wrong realm, volume, epoch or unprovisioned trusted scope.
    Context,
    /// The authenticated payload is not a canonical enrollment descriptor.
    Descriptor,
}

/// Shape-checked data with verified signature and expected scope. Fields are
/// private so even a correctly shaped but unverified descriptor cannot be
/// accidentally used where the supervisor requires this type.
pub struct VerifiedEnrollment {
    scope: Scope,
    descriptor: Enrollment,
    bytes: [u8; ENROLLMENT_BYTES],
}

impl VerifiedEnrollment {
    /// Access context for the independently authenticated deployment.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Typed enrollment fields.
    pub fn descriptor(&self) -> Enrollment {
        self.descriptor
    }

    /// Exact enrolled descriptor bytes to copy into a new capability frame.
    /// The supervisor must control that frame and grant READ only to the services.
    pub fn descriptor_bytes(&self) -> &[u8; ENROLLMENT_BYTES] {
        &self.bytes
    }
}

/// Construct the canonical public message for an independent offline signer.
/// This function does not sign, assert authority or accept runtime operator input.
pub fn signing_bytes(scope: Scope, descriptor: Enrollment) -> Result<[u8; SIGNED_BYTES], Error> {
    if scope.realm_id == [0; 16] || scope.volume_id != descriptor.volume_id {
        return Err(Error::Context);
    }
    let encoded = descriptor.encode();
    Enrollment::decode(&encoded).map_err(|_| Error::Descriptor)?;
    let mut out = [0; SIGNED_BYTES];
    out[..8].copy_from_slice(MAGIC);
    out[8..24].copy_from_slice(&scope.realm_id);
    out[24..32].copy_from_slice(&scope.epoch.get().to_le_bytes());
    out[DESCRIPTOR_OFFSET..].copy_from_slice(&encoded);
    Ok(out)
}

/// Verify a bounded detached record using an independently pinned provisioning
/// key and exact expected scope. Never accept a public key supplied by the record.
/// This verifies origin and context, not rollback of the TPM or trusted pins.
///
/// # Errors
/// Malformed, unsigned, incorrectly signed, out-of-context and structurally
/// invalid records are rejected without producing an authorized value.
pub fn verify_detached(
    record: &[u8],
    trusted_key: &[u8],
    scope: Scope,
) -> Result<VerifiedEnrollment, Error> {
    if record.len() != RECORD_BYTES || &record[..8] != MAGIC {
        return Err(Error::Format);
    }
    if scope.realm_id == [0; 16] || scope.volume_id == [0; 16] {
        return Err(Error::Context);
    }
    let raw_key: &[u8; VERIFYING_KEY_BYTES] = trusted_key.try_into().map_err(|_| Error::Key)?;
    let key = VerifyingKey::from_bytes(raw_key).map_err(|_| Error::Key)?;
    if key.is_weak() {
        return Err(Error::Key);
    }
    let (claimed, signature) = record.split_at(SIGNED_BYTES);
    let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    key.verify_strict(claimed, &signature)
        .map_err(|_| Error::Signature)?;
    if claimed[8..24] != scope.realm_id || claimed[24..32] != scope.epoch.get().to_le_bytes() {
        return Err(Error::Context);
    }
    let bytes: [u8; ENROLLMENT_BYTES] = claimed[DESCRIPTOR_OFFSET..]
        .try_into()
        .map_err(|_| Error::Format)?;
    let descriptor = Enrollment::decode(&bytes).map_err(|_| Error::Descriptor)?;
    if descriptor.volume_id != scope.volume_id {
        return Err(Error::Context);
    }
    Ok(VerifiedEnrollment {
        scope,
        descriptor,
        bytes,
    })
}

#[cfg(test)]
mod tests;
