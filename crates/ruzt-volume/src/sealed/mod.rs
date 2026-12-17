//! Native RuztFS v1: externally committed, encrypted copy-on-write trees.
//!
//! One writer exclusively owns both the device and anchor. The anchor must
//! independently preserve the exact chosen root across crashes, not infer it
//! from this device. No fallback to another tree, plaintext, or auto-format.
use super::{Block, Device, BLOCK_BYTES};
use alloc::vec::Vec;
use core::num::NonZeroU64;
use ruzt_fs::{Limits, MemoryStore};
use ruzt_seal::{MasterKey, Metadata, Position, RecordTag, VolumeId};
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;
mod tree;

pub const COMMITMENT_BYTES: usize = 48;
const EXTENT_BLOCKS: u64 = 272;
const CATALOG_PAGES: usize = 16;
const MAX_SNAPSHOTS: usize = 8;
pub const MIN_BLOCKS: u64 = 2 + 2 * EXTENT_BLOCKS;
const ROOT_BYTES: usize = 24 + CATALOG_PAGES * 16;
const HEADER_BYTES: usize = 32;
const COMMITMENT_MAGIC: &[u8; 8] = b"RZV1ANC\0";
const ROOT_MAGIC: &[u8; 8] = b"RZV1ROOT";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    volume: VolumeId,
    seq: NonZeroU64,
    tag: RecordTag,
}
impl Commitment {
    pub fn volume_id(&self) -> VolumeId {
        self.volume
    }
    pub fn sequence(&self) -> NonZeroU64 {
        self.seq
    }
    pub fn to_bytes(&self) -> [u8; COMMITMENT_BYTES] {
        let mut out = [0; COMMITMENT_BYTES];
        out[..8].copy_from_slice(COMMITMENT_MAGIC);
        out[8..24].copy_from_slice(&self.volume);
        out[24..32].copy_from_slice(&self.seq.get().to_le_bytes());
        out[32..48].copy_from_slice(&self.tag);
        out
    }
    /// Only checks encoding. The caller must verify provenance and freshness.
    pub fn from_trusted_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != COMMITMENT_BYTES || &bytes[..8] != COMMITMENT_MAGIC {
            return None;
        }
        Some(Self {
            volume: bytes[8..24].try_into().ok()?,
            seq: NonZeroU64::new(word(&bytes[24..32]))?,
            tag: bytes[32..48].try_into().ok()?,
        })
    }
}

/// A power-loss-safe implementation must return success only after making
/// `next` durably authoritative. On error its outcome may be uncertain.
/// Independent lifetime single-writer ownership is also required; CAS alone
/// does not serialize writers sharing the staging extents.
pub trait Anchor {
    type Error;
    fn load(&mut self) -> Result<Option<Commitment>, Self::Error>;
    fn publish(
        &mut self,
        expected: Option<Commitment>,
        next: Commitment,
    ) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<I, A> {
    Io(I),
    Anchor(A),
    Authentication,
    Invalid,
    Unprovisioned,
    InUse,
    Full,
    Memory,
    Dirty,
    NotFound,
    RemountRequired,
}

fn word(slice: &[u8]) -> u64 {
    u64::from_le_bytes(slice[..8].try_into().unwrap())
}
fn position(generation: NonZeroU64, index: u64) -> Position {
    Position { generation, index }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Root {
    generation: NonZeroU64,
    slot: u64,
    manifest_bytes: usize,
    tags: [RecordTag; CATALOG_PAGES],
}
impl Root {
    fn data_start(self) -> u64 {
        2 + self.slot * EXTENT_BLOCKS + CATALOG_PAGES as u64
    }
    fn encode(&self, dst: &mut [u8]) {
        dst[..8].copy_from_slice(&self.generation.get().to_le_bytes());
        dst[8..16].copy_from_slice(&self.slot.to_le_bytes());
        dst[16..24].copy_from_slice(&(self.manifest_bytes as u64).to_le_bytes());
        for (field, tag) in dst[24..].chunks_exact_mut(16).zip(self.tags) {
            field.copy_from_slice(&tag);
        }
    }
    fn decode(src: &[u8], extents: u64) -> Option<Self> {
        let generation = NonZeroU64::new(word(src))?;
        let slot = word(&src[8..]);
        let manifest_bytes = usize::try_from(word(&src[16..])).ok()?;
        if slot >= extents
            || !(tree::MIN_MANIFEST..=CATALOG_PAGES * BLOCK_BYTES).contains(&manifest_bytes)
        {
            return None;
        }
        let mut tags = [[0; 16]; CATALOG_PAGES];
        let used = manifest_bytes.div_ceil(BLOCK_BYTES);
        for (i, (tag, bytes)) in tags.iter_mut().zip(src[24..].chunks_exact(16)).enumerate() {
            *tag = bytes.try_into().ok()?;
            if i >= used && *tag != [0; 16] {
                return None;
            }
        }
        Some(Self {
            generation,
            slot,
            manifest_bytes,
            tags,
        })
    }
}
#[derive(Clone, Copy)]
struct Checkpoint {
    live: Root,
    snapshots: [Option<Root>; MAX_SNAPSHOTS],
}
impl Checkpoint {
    fn encode(&self, seq: NonZeroU64, blocks: u64, dst: &mut Block) {
        dst[..8].copy_from_slice(ROOT_MAGIC);
        dst[8..16].copy_from_slice(&seq.get().to_le_bytes());
        dst[16..24].copy_from_slice(&blocks.to_le_bytes());
        dst[24..32]
            .copy_from_slice(&(self.snapshots.iter().flatten().count() as u64).to_le_bytes());
        self.live
            .encode(&mut dst[HEADER_BYTES..HEADER_BYTES + ROOT_BYTES]);
        for (root, bytes) in self
            .snapshots
            .iter()
            .flatten()
            .zip(dst[HEADER_BYTES + ROOT_BYTES..].chunks_exact_mut(ROOT_BYTES))
        {
            root.encode(bytes);
        }
    }
    fn decode(seq: NonZeroU64, blocks: u64, src: &Block) -> Option<Self> {
        if &src[..8] != ROOT_MAGIC || word(&src[8..]) != seq.get() || word(&src[16..]) != blocks {
            return None;
        }
        let extents = (blocks - 2) / EXTENT_BLOCKS;
        let count = usize::try_from(word(&src[24..])).ok()?;
        if count > MAX_SNAPSHOTS || count as u64 + 2 > extents {
            return None;
        }
        let end = HEADER_BYTES + (1 + count) * ROOT_BYTES;
        if src[end..].iter().any(|&b| b != 0) {
            return None;
        }
        let live = Root::decode(&src[HEADER_BYTES..HEADER_BYTES + ROOT_BYTES], extents)?;
        let mut snapshots: [Option<Root>; MAX_SNAPSHOTS] = [None; MAX_SNAPSHOTS];
        for (i, bytes) in src[HEADER_BYTES + ROOT_BYTES..end]
            .chunks_exact(ROOT_BYTES)
            .enumerate()
        {
            let root = Root::decode(bytes, extents)?;
            if root.generation > live.generation
                || (root.generation == live.generation && root != live)
                || (root.slot == live.slot && root != live)
                || snapshots[..i]
                    .iter()
                    .flatten()
                    .any(|r| r.slot == root.slot || r.generation >= root.generation)
            {
                return None;
            }
            snapshots[i] = Some(root);
        }
        Some(Self { live, snapshots })
    }
}

pub struct Volume<D: Device, A: Anchor> {
    device: D,
    anchor: A,
    master: MasterKey,
    committed: Commitment,
    checkpoint: Checkpoint,
    store: MemoryStore,
    poisoned: bool,
}

impl<D: Device, A: Anchor> Volume<D, A> {
    /// Only for newly allocated scratch media. Both anchor and all addressed
    /// extents must be blank. Never call as a mount or repair fallback.
    pub fn format(
        mut device: D,
        mut anchor: A,
        master: MasterKey,
    ) -> Result<Self, Error<D::Error, A::Error>> {
        let blocks = device.blocks();
        if blocks < MIN_BLOCKS {
            return Err(Error::Invalid);
        }
        if anchor.load().map_err(Error::Anchor)?.is_some() {
            return Err(Error::InUse);
        }
        // Bound initialization and depth. Extra media is never probed or used.
        let used = 2 + extent_count(blocks) * EXTENT_BLOCKS;
        let mut buf = [0; BLOCK_BYTES];
        for index in 0..used {
            device.read(index, &mut buf).map_err(Error::Io)?;
            if buf.iter().any(|&b| b != 0) {
                return Err(Error::InUse);
            }
        }
        let store = MemoryStore::new(Limits::default()).map_err(|_| Error::Memory)?;
        let live = tree::write(&mut device, &master, 0, &store)?;
        device.flush().map_err(Error::Io)?;
        let checkpoint = Checkpoint {
            live,
            snapshots: [None; MAX_SNAPSHOTS],
        };
        let committed = stage::<D, A>(&mut device, &master, NonZeroU64::MIN, checkpoint)?;
        anchor.publish(None, committed).map_err(Error::Anchor)?;
        Ok(Self {
            device,
            anchor,
            master,
            committed,
            checkpoint,
            store,
            poisoned: false,
        })
    }

    pub fn mount(
        mut device: D,
        mut anchor: A,
        master: MasterKey,
    ) -> Result<Self, Error<D::Error, A::Error>> {
        let blocks = device.blocks();
        if blocks < MIN_BLOCKS {
            return Err(Error::Invalid);
        }
        let committed = anchor
            .load()
            .map_err(Error::Anchor)?
            .ok_or(Error::Unprovisioned)?;
        if committed.volume != master.volume_id() {
            return Err(Error::Authentication);
        }
        let index = committed.seq.get() % 2;
        let mut buf = Zeroizing::new([0; BLOCK_BYTES]);
        device.read(index, &mut buf).map_err(Error::Io)?;
        master
            .open_metadata(
                Metadata::Checkpoint,
                position(committed.seq, index),
                &committed.tag,
                buf.as_mut(),
            )
            .map_err(|_| Error::Authentication)?;
        let checkpoint = Checkpoint::decode(committed.seq, blocks, &buf).ok_or(Error::Invalid)?;
        if core::iter::once(&checkpoint.live)
            .chain(checkpoint.snapshots.iter().flatten())
            .any(|r| r.slot >= extent_count(blocks))
        {
            return Err(Error::Invalid);
        }
        let store = tree::read(&mut device, &master, checkpoint.live)?;
        Ok(Self {
            device,
            anchor,
            master,
            committed,
            checkpoint,
            store,
            poisoned: false,
        })
    }

    pub fn into_components(self) -> (D, A, MasterKey) {
        (self.device, self.anchor, self.master)
    }
    fn ready(&self) -> Result<(), Error<D::Error, A::Error>> {
        if self.poisoned {
            Err(Error::RemountRequired)
        } else {
            Ok(())
        }
    }
    pub fn store(&self) -> Result<&MemoryStore, Error<D::Error, A::Error>> {
        self.ready()?;
        Ok(&self.store)
    }
    pub fn store_mut(&mut self) -> Result<&mut MemoryStore, Error<D::Error, A::Error>> {
        self.ready()?;
        Ok(&mut self.store)
    }
    pub fn commitment(&self) -> Result<Commitment, Error<D::Error, A::Error>> {
        self.ready()?;
        Ok(self.committed)
    }
    pub fn save(&mut self) -> Result<(), Error<D::Error, A::Error>> {
        self.ready()?;
        if self.store.generation() == self.checkpoint.live.generation.get() {
            return Ok(());
        }
        let available = (0..extent_count(self.device.blocks()))
            .find(|slot| {
                *slot != self.checkpoint.live.slot
                    && !self
                        .checkpoint
                        .snapshots
                        .iter()
                        .flatten()
                        .any(|r| r.slot == *slot)
            })
            .ok_or(Error::Full)?;
        self.poisoned = true;
        let live = tree::write(&mut self.device, &self.master, available, &self.store)?;
        self.device.flush().map_err(Error::Io)?;
        self.replace(Checkpoint {
            live,
            ..self.checkpoint
        })
    }
    fn replace(&mut self, checkpoint: Checkpoint) -> Result<(), Error<D::Error, A::Error>> {
        let seq = self.committed.seq.checked_add(1).ok_or(Error::Full)?;
        self.poisoned = true;
        let pending = stage::<D, A>(&mut self.device, &self.master, seq, checkpoint)?;
        self.anchor
            .publish(Some(self.committed), pending)
            .map_err(Error::Anchor)?;
        self.checkpoint = checkpoint;
        self.committed = pending;
        self.poisoned = false;
        Ok(())
    }
    fn clean(&self) -> Result<(), Error<D::Error, A::Error>> {
        self.ready()?;
        if self.checkpoint.live.generation.get() == self.store.generation() {
            Ok(())
        } else {
            Err(Error::Dirty)
        }
    }
    pub fn snapshots(&self) -> Result<impl Iterator<Item = u64> + '_, Error<D::Error, A::Error>> {
        self.ready()?;
        Ok(self
            .checkpoint
            .snapshots
            .iter()
            .flatten()
            .map(|r| r.generation.get()))
    }
    pub fn snapshot(&mut self) -> Result<u64, Error<D::Error, A::Error>> {
        self.clean()?;
        let mut next = self.checkpoint;
        let generation = next.live.generation.get();
        if !self.snapshots()?.any(|g| g == generation) {
            let count = next.snapshots.iter().flatten().count();
            if count == MAX_SNAPSHOTS || (count as u64) + 3 > extent_count(self.device.blocks()) {
                return Err(Error::Full);
            }
            next.snapshots[count] = Some(next.live);
            self.replace(next)?;
        }
        Ok(generation)
    }
    pub fn read_snapshot(
        &mut self,
        generation: u64,
    ) -> Result<MemoryStore, Error<D::Error, A::Error>> {
        self.ready()?;
        let root = self
            .checkpoint
            .snapshots
            .iter()
            .flatten()
            .find(|r| r.generation.get() == generation)
            .copied()
            .ok_or(Error::NotFound)?;
        tree::read(&mut self.device, &self.master, root)
    }
    pub fn release(&mut self, generation: u64) -> Result<(), Error<D::Error, A::Error>> {
        self.clean()?;
        let mut next = self.checkpoint;
        let index = next
            .snapshots
            .iter()
            .position(|r| r.is_some_and(|r| r.generation.get() == generation))
            .ok_or(Error::NotFound)?;
        next.snapshots.copy_within(index + 1.., index);
        next.snapshots[MAX_SNAPSHOTS - 1] = None;
        self.replace(next)
    }
}

fn extent_count(blocks: u64) -> u64 {
    ((blocks - 2) / EXTENT_BLOCKS).min((MAX_SNAPSHOTS + 2) as u64)
}

fn stage<D: Device, A: Anchor>(
    device: &mut D,
    master: &MasterKey,
    seq: NonZeroU64,
    checkpoint: Checkpoint,
) -> Result<Commitment, Error<D::Error, A::Error>> {
    let mut data = Zeroizing::new([0; BLOCK_BYTES]);
    checkpoint.encode(seq, device.blocks(), &mut data);
    let index = seq.get() % 2;
    let tag = master
        .seal_metadata(Metadata::Checkpoint, position(seq, index), data.as_mut())
        .map_err(|_| Error::Invalid)?;
    device.write(index, &data).map_err(Error::Io)?;
    device.flush().map_err(Error::Io)?;
    Ok(Commitment {
        volume: master.volume_id(),
        seq,
        tag,
    })
}

/// Deliberately untrusted and non-production: keeps a root on the QEMU test
/// image solely to exercise the guest path. Rollback is NOT detected.
#[cfg(feature = "fixture-anchor")]
pub mod fixture {
    use super::*;
    pub const SIDECAR_BLOCKS: u64 = 2;

    pub struct DiskAnchor<D> {
        device: D,
        index: u64,
    }
    #[derive(Debug, PartialEq, Eq)]
    pub enum DiskAnchorError<E> {
        Io(E),
        Malformed,
        UnexpectedRoot,
    }
    impl<D: Device> DiskAnchor<D> {
        pub fn new(device: D) -> Option<Self> {
            let index = device.blocks().checked_sub(1)?;
            Some(Self { device, index })
        }
    }
    impl<D: Device> Anchor for DiskAnchor<D> {
        type Error = DiskAnchorError<D::Error>;
        fn load(&mut self) -> Result<Option<Commitment>, Self::Error> {
            let mut block = [0; BLOCK_BYTES];
            self.device
                .read(self.index, &mut block)
                .map_err(DiskAnchorError::Io)?;
            if block.iter().all(|&b| b == 0) {
                return Ok(None);
            }
            if block[COMMITMENT_BYTES..].iter().any(|&b| b != 0) {
                return Err(DiskAnchorError::Malformed);
            }
            Commitment::from_trusted_bytes(&block[..COMMITMENT_BYTES])
                .map(Some)
                .ok_or(DiskAnchorError::Malformed)
        }
        fn publish(
            &mut self,
            expected: Option<Commitment>,
            next: Commitment,
        ) -> Result<(), Self::Error> {
            if self.load()? != expected {
                return Err(DiskAnchorError::UnexpectedRoot);
            }
            let mut block = [0; BLOCK_BYTES];
            block[..COMMITMENT_BYTES].copy_from_slice(&next.to_bytes());
            self.device
                .write(self.index, &block)
                .map_err(DiskAnchorError::Io)?;
            self.device.flush().map_err(DiskAnchorError::Io)
        }
    }

    /// Transparent subrange exposing only tree sectors, not the two fixture
    /// sidecar blocks used by the key envelope and simulated anchor.
    pub struct TreeDevice<D>(pub D);
    impl<D: Device> Device for TreeDevice<D> {
        type Error = D::Error;
        fn blocks(&self) -> u64 {
            self.0.blocks().saturating_sub(SIDECAR_BLOCKS)
        }
        fn read(&mut self, block: u64, dest: &mut Block) -> Result<(), D::Error> {
            assert!(block < self.blocks());
            self.0.read(block, dest)
        }
        fn write(&mut self, block: u64, src: &Block) -> Result<(), D::Error> {
            assert!(block < self.blocks());
            self.0.write(block, src)
        }
        fn flush(&mut self) -> Result<(), D::Error> {
            self.0.flush()
        }
    }
}
