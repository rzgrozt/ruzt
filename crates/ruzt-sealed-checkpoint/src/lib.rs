//! Experimental, fixed-size checkpoint fixture for exactly one native named document.
//! No implicit key provisioning, latest-root guessing, v0 fallback, or userspace mount.
//! See `docs/sealed-checkpoint.md` for the external anchor and single-writer contract.
#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU64;
use rand_core::TryCryptoRng;
use ruzt_fs::Name;
use ruzt_seal::{FileKey, MasterKey, Metadata, Position, RecordTag, VolumeId, WRAPPED_BYTES};
use ruzt_volume::{Block, Device, BLOCK_BYTES};
use zeroize::Zeroizing;

pub const DEVICE_BLOCKS: u64 = 6;
pub const ANCHOR_BYTES: usize = 48;
const ROOT: &[u8; 8] = b"RZCKPT01";
const CATALOG: &[u8; 8] = b"RZCATL01";
const ANCHOR: &[u8; 8] = b"RZANCH01";
const DOC_TAG: usize = 8 + 8 + 2 + 1 + WRAPPED_BYTES;
const NAME: usize = DOC_TAG + 16;
const _: () = assert!(
    BLOCK_BYTES == ruzt_seal::RECORD_MAX
        && BLOCK_BYTES <= u16::MAX as usize
        && NAME + ruzt_fs::MAX_NAME_BYTES <= BLOCK_BYTES
        && ruzt_fs::MAX_NAME_BYTES <= u8::MAX as usize
);

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Io(E),
    Invalid,
    Bounds,
    InUse,
    Seal(ruzt_seal::Error),
}
impl<E> From<ruzt_seal::Error> for Error<E> {
    fn from(value: ruzt_seal::Error) -> Self {
        Self::Seal(value)
    }
}

/// A detachable root commitment. It establishes freshness ONLY if the caller retrieves
/// the exact value from trusted, durable, replay-protected external storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Commitment {
    volume: VolumeId,
    sequence: NonZeroU64,
    root: RecordTag,
}
impl Commitment {
    pub fn sequence(&self) -> NonZeroU64 {
        self.sequence
    }
    pub fn encode(&self) -> [u8; ANCHOR_BYTES] {
        let mut out = [0; ANCHOR_BYTES];
        out[..8].copy_from_slice(ANCHOR);
        out[8..24].copy_from_slice(&self.volume);
        out[24..32].copy_from_slice(&self.sequence.get().to_le_bytes());
        out[32..].copy_from_slice(&self.root);
        out
    }
    /// Parsing checks shape only; caller must establish provenance and freshness.
    pub fn from_trusted_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ANCHOR_BYTES || &bytes[..8] != ANCHOR {
            return None;
        }
        Some(Self {
            volume: bytes[8..24].try_into().ok()?,
            sequence: NonZeroU64::new(u64::from_le_bytes(bytes[24..32].try_into().ok()?))?,
            root: bytes[32..].try_into().ok()?,
        })
    }
}

/// Output is returned only after the root, catalog and complete padded data record verify.
pub struct Document {
    pub object: NonZeroU64,
    pub name: Name,
    bytes: Zeroizing<Block>,
    len: usize,
}
impl Document {
    pub fn contents(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct Record {
    doc: Document,
    wrapped: [u8; WRAPPED_BYTES],
    key: FileKey,
}
fn pos(seq: NonZeroU64, offset: u64) -> Position {
    Position {
        generation: seq,
        index: (seq.get() % 2) * 3 + offset,
    }
}
fn geometry<D: Device>(dev: &D) -> Result<(), Error<D::Error>> {
    if dev.blocks() == DEVICE_BLOCKS {
        Ok(())
    } else {
        Err(Error::Bounds)
    }
}
fn checked_root<D: Device>(
    dev: &mut D,
    master: &MasterKey,
    anchor: Commitment,
) -> Result<Record, Error<D::Error>> {
    geometry(dev)?;
    if master.volume_id() != anchor.volume {
        return Err(Error::Invalid);
    }
    let at = |offset| pos(anchor.sequence, offset);
    let mut buf = Zeroizing::new([0; BLOCK_BYTES]);

    dev.read(at(0).index, &mut buf).map_err(Error::Io)?;
    master.open_metadata(Metadata::Checkpoint, at(0), &anchor.root, buf.as_mut())?;
    // Exactly one catalog at an implicit fixed LBA. Reserved and tail bytes must be canonical.
    if &buf[..8] != ROOT
        || buf[8..16] != anchor.sequence.get().to_le_bytes()
        || buf[32..].iter().any(|&b| b != 0)
    {
        return Err(Error::Invalid);
    }
    let cat_tag: RecordTag = buf[16..32].try_into().map_err(|_| Error::Invalid)?;

    dev.read(at(1).index, &mut buf).map_err(Error::Io)?;
    master.open_metadata(Metadata::Catalog, at(1), &cat_tag, buf.as_mut())?;
    if &buf[..8] != CATALOG {
        return Err(Error::Invalid);
    }
    let object = NonZeroU64::new(u64::from_le_bytes(
        buf[8..16].try_into().map_err(|_| Error::Invalid)?,
    ))
    .ok_or(Error::Invalid)?;
    let len = usize::from(u16::from_le_bytes(
        buf[16..18].try_into().map_err(|_| Error::Invalid)?,
    ));
    let name_len = usize::from(buf[18]);
    if len > BLOCK_BYTES || buf[NAME + name_len..].iter().any(|&b| b != 0) {
        return Err(Error::Invalid);
    }
    let name =
        Name::new(core::str::from_utf8(&buf[NAME..NAME + name_len]).map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Invalid)?;
    let wrapped: [u8; WRAPPED_BYTES] = buf[19..DOC_TAG].try_into().map_err(|_| Error::Invalid)?;
    let data_tag: RecordTag = buf[DOC_TAG..NAME].try_into().map_err(|_| Error::Invalid)?;
    let key = master.open_file_key(object, &wrapped)?;

    dev.read(at(2).index, &mut buf).map_err(Error::Io)?;
    key.open_chunk(at(2), &data_tag, buf.as_mut())?;
    if buf[len..].iter().any(|&b| b != 0) {
        return Err(Error::Invalid);
    }
    Ok(Record {
        doc: Document {
            object,
            name,
            bytes: buf,
            len,
        },
        wrapped,
        key,
    })
}
pub fn open<D: Device>(
    dev: &mut D,
    master: &MasterKey,
    anchor: Commitment,
) -> Result<Document, Error<D::Error>> {
    Ok(checked_root(dev, master, anchor)?.doc)
}

/// For an explicitly designated, exactly-six-block scratch extent. All six blocks must be zero.
/// No live disk selector or reformat operation is provided.
pub fn stage_first<D: Device>(
    dev: &mut D,
    master: &MasterKey,
    rng: &mut impl TryCryptoRng,
    object: NonZeroU64,
    name: Name,
    data: &[u8],
) -> Result<Commitment, Error<D::Error>> {
    geometry(dev)?;
    if data.len() > BLOCK_BYTES {
        return Err(Error::Bounds);
    }
    {
        let mut buf = Zeroizing::new([0; BLOCK_BYTES]);
        for i in 0..DEVICE_BLOCKS {
            dev.read(i, &mut buf).map_err(Error::Io)?;
            if buf.iter().any(|&b| b != 0) {
                return Err(Error::InUse);
            }
        }
    }
    let (key, wrapped) = master.create_file_key(object, rng)?;
    let info = FileInfo {
        object,
        name,
        wrapped,
    };
    stage(dev, master, NonZeroU64::MIN, &key, info, data)
}

/// Only the single writer, holding the current external anchor, may stage a replacement.
/// The returned commitment is *not* an acknowledgement or a published root.
/// On any error, reacquire the actual trusted anchor before retrying.
pub fn stage_next<D: Device>(
    dev: &mut D,
    master: &MasterKey,
    current: Commitment,
    name: Name,
    data: &[u8],
) -> Result<Commitment, Error<D::Error>> {
    if data.len() > BLOCK_BYTES {
        return Err(Error::Bounds);
    }
    let seq = current.sequence.checked_add(1).ok_or(Error::Bounds)?;
    let old = checked_root(dev, master, current)?;
    let info = FileInfo {
        object: old.doc.object,
        name,
        wrapped: old.wrapped,
    };
    drop(old.doc);
    stage(dev, master, seq, &old.key, info, data)
}
struct FileInfo {
    object: NonZeroU64,
    name: Name,
    wrapped: [u8; WRAPPED_BYTES],
}
fn stage<D: Device>(
    dev: &mut D,
    master: &MasterKey,
    seq: NonZeroU64,
    key: &FileKey,
    info: FileInfo,
    data: &[u8],
) -> Result<Commitment, Error<D::Error>> {
    let at = |offset| pos(seq, offset);
    let mut buf = Zeroizing::new([0; BLOCK_BYTES]);
    buf[..data.len()].copy_from_slice(data);
    let data_tag = key.seal_chunk(at(2), buf.as_mut())?;
    dev.write(at(2).index, &buf).map_err(Error::Io)?;

    buf.fill(0);
    buf[..8].copy_from_slice(CATALOG);
    buf[8..16].copy_from_slice(&info.object.get().to_le_bytes());
    buf[16..18].copy_from_slice(&(data.len() as u16).to_le_bytes());
    let name = info.name.as_str().as_bytes();
    buf[18] = name.len() as u8;
    buf[19..DOC_TAG].copy_from_slice(&info.wrapped);
    buf[DOC_TAG..NAME].copy_from_slice(&data_tag);
    buf[NAME..NAME + name.len()].copy_from_slice(name);
    let cat_tag = master.seal_metadata(Metadata::Catalog, at(1), buf.as_mut())?;
    dev.write(at(1).index, &buf).map_err(Error::Io)?;
    dev.flush().map_err(Error::Io)?;

    buf.fill(0);
    buf[..8].copy_from_slice(ROOT);
    buf[8..16].copy_from_slice(&seq.get().to_le_bytes());
    buf[16..32].copy_from_slice(&cat_tag);
    let root = master.seal_metadata(Metadata::Checkpoint, at(0), buf.as_mut())?;
    dev.write(at(0).index, &buf).map_err(Error::Io)?;
    dev.flush().map_err(Error::Io)?;
    Ok(Commitment {
        volume: master.volume_id(),
        sequence: seq,
        root,
    })
}

#[cfg(test)]
mod tests;
