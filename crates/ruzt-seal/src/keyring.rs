use super::*;
pub use argon2::Block as ScratchBlock;
use argon2::{Algorithm, Argon2, Params, Version};

pub const KDF_BLOCKS: usize = 65536;
const NORMAL: usize = SUITE.len() + 16;
const RECOVERY: usize = NORMAL + WRAPPED_BYTES;
const CHECK: usize = RECOVERY + WRAPPED_BYTES;
pub const HEADER_BYTES: usize = CHECK + 16;

pub struct NormalKey {
    id: VolumeId,
    key: Secret,
}
impl NormalKey {
    /// TPM secret is the high-entropy result of a separately authorized unseal, never disk data.
    /// The caller owns and clears its passphrase and TPM buffers. No attacker-selected KDF parameters.
    pub fn derive(
        id: VolumeId,
        passphrase: &[u8],
        tpm_secret: &[u8; 32],
        scratch: &mut [ScratchBlock],
    ) -> Result<Self, Error> {
        if passphrase.is_empty() || passphrase.len() > 1024 || scratch.len() != KDF_BLOCKS {
            return Err(Error::Bounds);
        }
        let params = Params::new(KDF_BLOCKS as u32, 3, 4, Some(KEY)).map_err(|_| Error::Bounds)?;
        let kdf = Argon2::new_with_secret(tpm_secret, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| Error::Bounds)?;
        let mut key = Zeroizing::new([0; KEY]);
        let result =
            kdf.hash_password_into_with_memory(passphrase, &id, key.as_mut(), &mut *scratch);
        for block in scratch {
            block.zeroize();
        }
        result.map_err(|_| Error::Bounds)?;
        Ok(Self { id, key })
    }
}

pub struct RecoveryKey(Secret);
impl RecoveryKey {
    pub fn generate(rng: &mut impl TryCryptoRng) -> Result<Self, Error> {
        fresh(rng).map(Self)
    }
    /// Only accept exact, high-entropy binary recovery keys from controlled offline custody.
    pub fn from_backup(bytes: Zeroizing<[u8; KEY]>) -> Self {
        Self(bytes)
    }
    /// For an explicit, separately secured offline backup. Never store next to the volume.
    pub fn backup_bytes(&self) -> &[u8; KEY] {
        &self.0
    }
}

/// Fixed-size authenticated both-slot key envelope, NOT a filesystem superblock.
/// Its volume ID is public but must be compared to an independently expected ID on unlock.
pub struct Header([u8; HEADER_BYTES]);
impl Header {
    /// Atomically persist the *whole* returned envelope when integrating key slot changes.
    pub fn build(
        master: &MasterKey,
        normal: &NormalKey,
        recovery: &RecoveryKey,
    ) -> Result<Self, Error> {
        if normal.id != master.id {
            return Err(Error::Authentication);
        }
        let mut bytes = [0; HEADER_BYTES];
        bytes[..8].copy_from_slice(SUITE);
        bytes[8..NORMAL].copy_from_slice(&master.id);
        let normal_slot = wrap(
            &normal.key,
            &[SUITE, b"normal-slot", &master.id],
            &master.key,
        )?;
        let recovery_slot = wrap(
            &recovery.0,
            &[SUITE, b"recovery-slot", &master.id],
            &master.key,
        )?;
        bytes[NORMAL..RECOVERY].copy_from_slice(&normal_slot);
        bytes[RECOVERY..CHECK].copy_from_slice(&recovery_slot);
        let tag = seal(&master.key, &[SUITE, b"keyring", &bytes[..CHECK]], &mut [])?;
        bytes[CHECK..].copy_from_slice(&tag);
        Ok(Self(bytes))
    }
    pub fn from_bytes(input: &[u8]) -> Result<Self, Error> {
        input.try_into().map(Self).map_err(|_| Error::Bounds)
    }
    pub fn as_bytes(&self) -> &[u8; HEADER_BYTES] {
        &self.0
    }
    pub fn unlock_normal(&self, normal: &NormalKey) -> Result<MasterKey, Error> {
        self.unlock(
            normal.id,
            &normal.key,
            b"normal-slot",
            &self.0[NORMAL..RECOVERY],
        )
    }
    pub fn unlock_recovery(
        &self,
        expected_volume: VolumeId,
        recovery: &RecoveryKey,
    ) -> Result<MasterKey, Error> {
        self.unlock(
            expected_volume,
            &recovery.0,
            b"recovery-slot",
            &self.0[RECOVERY..CHECK],
        )
    }
    fn unlock(
        &self,
        id: VolumeId,
        k: &Secret,
        role: &[u8],
        slot: &[u8],
    ) -> Result<MasterKey, Error> {
        if &self.0[..8] != SUITE || self.0[8..NORMAL] != id {
            return Err(Error::Authentication);
        }
        let key = unwrap(k, &[SUITE, role, &id], slot)?;
        open(
            &key,
            &[SUITE, b"keyring", &self.0[..CHECK]],
            self.0[CHECK..].try_into().map_err(|_| Error::Bounds)?,
            &mut [],
        )?;
        Ok(MasterKey { id, key })
    }
}
