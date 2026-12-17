//! Experimental authenticated storage records. This crate neither mounts nor formats a disk.
//! See `docs/storage-sealing.md` for the required trust and publication protocol.
#![no_std]
#![forbid(unsafe_code)]

use aes_siv::{siv::Aes256Siv, KeyInit};
use core::num::NonZeroU64;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, Zeroizing};

mod keyring;
#[cfg(feature = "trusted-handoff")]
mod handoff;
#[cfg(feature = "trusted-handoff")]
pub use handoff::AUTHORIZED_HANDOFF_BYTES;
pub use keyring::{Header, NormalKey, RecoveryKey, ScratchBlock, HEADER_BYTES, KDF_BLOCKS};

const SUITE: &[u8; 8] = b"RZSEAL01";
const KEY: usize = 64;
type Secret = Zeroizing<[u8; KEY]>;
/// Upper bound on one logical record (not an on-disk block layout).
pub const RECORD_MAX: usize = 4096;
pub const WRAPPED_BYTES: usize = 16 + KEY;
/// Keep this tag in an independently authenticated parent, not with untrusted payload bytes alone.
pub type RecordTag = [u8; 16];
pub type VolumeId = [u8; 16];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Authentication,
    Bounds,
    Entropy,
}

fn fresh(rng: &mut impl TryCryptoRng) -> Result<Secret, Error> {
    let mut key = Zeroizing::new([0; KEY]);
    rng.try_fill_bytes(key.as_mut())
        .map_err(|_| Error::Entropy)?;
    Ok(key)
}

fn seal(key: &Secret, ad: &[&[u8]], buf: &mut [u8]) -> Result<RecordTag, Error> {
    if buf.len() > RECORD_MAX {
        return Err(Error::Bounds);
    }
    Aes256Siv::new_from_slice(key.as_ref())
        .map_err(|_| Error::Bounds)?
        .encrypt_inout_detached(ad, buf.into())
        .map(Into::into)
        .map_err(|_| Error::Bounds)
}
fn open(key: &Secret, ad: &[&[u8]], tag: &RecordTag, buf: &mut [u8]) -> Result<(), Error> {
    if buf.len() > RECORD_MAX {
        return Err(Error::Bounds);
    }
    let result = Aes256Siv::new_from_slice(key.as_ref())
        .map_err(|_| Error::Bounds)?
        .decrypt_inout_detached(ad, (&mut *buf).into(), tag.into());
    if result.is_err() {
        buf.zeroize();
        return Err(Error::Authentication);
    }
    Ok(())
}

fn wrap(key: &Secret, ad: &[&[u8]], child: &Secret) -> Result<[u8; WRAPPED_BYTES], Error> {
    let mut result = [0; WRAPPED_BYTES];
    let mut scratch = Zeroizing::new([0; KEY]);
    scratch.copy_from_slice(child.as_ref());
    let tag = seal(key, ad, scratch.as_mut())?;
    result[..16].copy_from_slice(&tag);
    result[16..].copy_from_slice(scratch.as_ref());
    Ok(result)
}
fn unwrap(key: &Secret, ad: &[&[u8]], wrapped: &[u8]) -> Result<Secret, Error> {
    let mut secret = Zeroizing::new([0; KEY]);
    let (tag, data) = wrapped.split_at_checked(16).ok_or(Error::Bounds)?;
    if data.len() != KEY {
        return Err(Error::Bounds);
    }
    secret.copy_from_slice(data);
    open(
        key,
        ad,
        tag.try_into().map_err(|_| Error::Bounds)?,
        secret.as_mut(),
    )?;
    Ok(secret)
}

/// Never `Debug` or serializable to plaintext.
pub struct MasterKey {
    id: VolumeId,
    key: Secret,
}
impl MasterKey {
    /// New volume IDs and master keys must come from a provisioned cryptographic RNG.
    pub fn generate(rng: &mut impl TryCryptoRng) -> Result<Self, Error> {
        let mut id = [0; 16];
        rng.try_fill_bytes(&mut id).map_err(|_| Error::Entropy)?;
        Ok(Self {
            id,
            key: fresh(rng)?,
        })
    }
    pub fn volume_id(&self) -> VolumeId {
        self.id
    }

    pub fn create_file_key(
        &self,
        object: NonZeroU64,
        rng: &mut impl TryCryptoRng,
    ) -> Result<(FileKey, [u8; WRAPPED_BYTES]), Error> {
        let key = fresh(rng)?;
        let wrapped = wrap(
            &self.key,
            &[SUITE, b"file-key", &self.id, &object.get().to_le_bytes()],
            &key,
        )?;
        Ok((
            FileKey {
                volume: self.id,
                object,
                key,
            },
            wrapped,
        ))
    }
    /// V1 volume file keys: domain-separated keyed BLAKE2b-512, without
    /// reusable object identifiers or an external counter. This does not
    /// replace independently generated keys in the wrapped-key format.
    pub fn derive_volume_file_key(&self, object: NonZeroU64) -> FileKey {
        use blake2::digest::{KeyInit as BlakeKeyInit, Mac as BlakeMac};
        let mut prf = <blake2::Blake2bMac512 as BlakeKeyInit>::new_from_slice(self.key.as_ref())
            .expect("64-byte BLAKE2b key");
        BlakeMac::update(&mut prf, b"RuztFS v1 derived object key\0");
        BlakeMac::update(&mut prf, &self.id);
        BlakeMac::update(&mut prf, &object.get().to_le_bytes());
        let mut derived = BlakeMac::finalize(prf).into_bytes();
        let mut key = Zeroizing::new([0; KEY]);
        key.copy_from_slice(&derived);
        derived.as_mut_slice().zeroize();
        FileKey {
            volume: self.id,
            object,
            key,
        }
    }
    pub fn open_file_key(&self, object: NonZeroU64, wrapped: &[u8]) -> Result<FileKey, Error> {
        let key = unwrap(
            &self.key,
            &[SUITE, b"file-key", &self.id, &object.get().to_le_bytes()],
            wrapped,
        )?;
        Ok(FileKey {
            volume: self.id,
            object,
            key,
        })
    }
    pub fn seal_metadata(
        &self,
        kind: Metadata,
        at: Position,
        buf: &mut [u8],
    ) -> Result<RecordTag, Error> {
        seal(
            &self.key,
            &[SUITE, kind.label(), &self.id, &at.bytes()],
            buf,
        )
    }
    pub fn open_metadata(
        &self,
        kind: Metadata,
        at: Position,
        expected: &RecordTag,
        buf: &mut [u8],
    ) -> Result<(), Error> {
        open(
            &self.key,
            &[SUITE, kind.label(), &self.id, &at.bytes()],
            expected,
            buf,
        )
    }
}

#[derive(Clone, Copy)]
pub enum Metadata {
    Checkpoint,
    Catalog,
    Snapshots,
}
impl Metadata {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Checkpoint => b"checkpoint",
            Self::Catalog => b"catalog",
            Self::Snapshots => b"snapshots",
        }
    }
}

/// `generation` and `index` must come from the verified parent, not the unauthenticated child.
#[derive(Clone, Copy)]
pub struct Position {
    pub generation: NonZeroU64,
    pub index: u64,
}
impl Position {
    fn bytes(self) -> [u8; 16] {
        let mut position = [0; 16];
        position[..8].copy_from_slice(&self.generation.get().to_le_bytes());
        position[8..].copy_from_slice(&self.index.to_le_bytes());
        position
    }
}
pub struct FileKey {
    volume: VolumeId,
    object: NonZeroU64,
    key: Secret,
}
impl FileKey {
    pub fn seal_chunk(&self, at: Position, buf: &mut [u8]) -> Result<RecordTag, Error> {
        seal(
            &self.key,
            &[
                SUITE,
                b"file-data",
                &self.volume,
                &self.object.get().to_le_bytes(),
                &at.bytes(),
            ],
            buf,
        )
    }
    pub fn open_chunk(
        &self,
        at: Position,
        expected: &RecordTag,
        buf: &mut [u8],
    ) -> Result<(), Error> {
        open(
            &self.key,
            &[
                SUITE,
                b"file-data",
                &self.volume,
                &self.object.get().to_le_bytes(),
                &at.bytes(),
            ],
            expected,
            buf,
        )
    }
}

#[cfg(test)]
mod tests;
