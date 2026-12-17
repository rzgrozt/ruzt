//! Copy-on-write storage for bounded RuztFS volumes.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
pub const BLOCK_BYTES: usize = 4096;
pub type Block = [u8; BLOCK_BYTES];

/// Writes are ordered across successful flushes. A failed write or flush may
/// have reached stable media, so the caller must remount after an I/O error.
pub trait Device {
    type Error;
    fn blocks(&self) -> u64;
    fn read(&mut self, block: u64, out: &mut Block) -> Result<(), Self::Error>;
    fn write(&mut self, block: u64, data: &Block) -> Result<(), Self::Error>;
    fn flush(&mut self) -> Result<(), Self::Error>;
}

use ruzt_fs::{Limits, MemoryStore};
use sha2::{Digest, Sha256};

mod extent;
pub mod sealed;
#[cfg(test)]
mod tests;

// V0 uses fixed whole-tree extents. A later extent map can share individual
// unchanged files. Two checkpoint slots must never overwrite each other's data.
const EXTENT_BLOCKS: u64 = 160;
const MAX_SNAPSHOTS: usize = 8;
pub const MIN_BLOCKS: u64 = 2 + EXTENT_BLOCKS * 3;
const CHECKSUM: usize = BLOCK_BYTES - 32;
const MAGIC: &[u8; 8] = b"RUZTFS\0\0";

#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    Io(E),
    Corrupt,
    InUse,
    TooSmall,
    Full,
    Memory,
    NotFound,
    Dirty,
    RemountRequired,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Root {
    generation: u64,
    slot: u64,
    catalog: u64,
    bytes: u64,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Default)]
struct Checkpoint {
    sequence: u64,
    live: Root,
    snapshots: [Root; MAX_SNAPSHOTS],
    count: usize,
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

impl Checkpoint {
    fn roots(&self) -> impl Iterator<Item = &Root> {
        core::iter::once(&self.live).chain(&self.snapshots[..self.count])
    }

    fn encode(&self, blocks: u64, out: &mut Block) {
        out.fill(0);
        out[..8].copy_from_slice(MAGIC);
        out[8..16].copy_from_slice(&blocks.to_le_bytes());
        out[16..24].copy_from_slice(&self.sequence.to_le_bytes());
        out[24..32].copy_from_slice(&(self.count as u64).to_le_bytes());
        for (region, root) in out[32..].chunks_exact_mut(64).zip(self.roots()) {
            for (field, value) in region.chunks_exact_mut(8).zip([
                root.generation,
                root.slot,
                root.catalog,
                root.bytes,
            ]) {
                field.copy_from_slice(&value.to_le_bytes());
            }
            region[32..].copy_from_slice(&root.digest);
        }
        let hash = Sha256::digest(&out[..CHECKSUM]);
        out[CHECKSUM..].copy_from_slice(&hash);
    }

    fn decode(data: &Block, blocks: u64, index: u64) -> Option<Self> {
        if &data[..8] != MAGIC
            || word(&data[8..]) != blocks
            || Sha256::digest(&data[..CHECKSUM])[..] != data[CHECKSUM..]
        {
            return None;
        }
        let mut result = Checkpoint {
            sequence: word(&data[16..]),
            count: usize::try_from(word(&data[24..])).ok()?,
            ..Default::default()
        };
        if result.sequence == 0
            || result.sequence % 2 != index
            || result.count > MAX_SNAPSHOTS
            || result.count as u64 + 2 > (blocks - 2) / EXTENT_BLOCKS
        {
            return None;
        }
        let end = 32 + (1 + result.count) * 64;
        if data[end..CHECKSUM].iter().any(|b| *b != 0) {
            return None;
        }
        for (i, region) in data[32..end].chunks_exact(64).enumerate() {
            let root = Root {
                generation: word(region),
                slot: word(&region[8..]),
                catalog: word(&region[16..]),
                bytes: word(&region[24..]),
                digest: region[32..].try_into().ok()?,
            };
            if root.generation == 0
                || root.slot >= (blocks - 2) / EXTENT_BLOCKS
                || root.catalog < 72
                || root.catalog > 32 + 128 * (40 + 255)
                || root.bytes < root.catalog
                || root.bytes > root.catalog + 512 * 1024
            {
                return None;
            }
            if i == 0 {
                result.live = root;
            } else {
                if root.generation > result.live.generation
                    || (i > 1 && result.snapshots[i - 2].generation >= root.generation)
                    || (root.generation == result.live.generation && root != result.live)
                    || (root.slot == result.live.slot && root != result.live)
                    || result.snapshots[..i - 1]
                        .iter()
                        .any(|s| s.slot == root.slot)
                {
                    return None;
                }
                result.snapshots[i - 1] = root;
            }
        }
        Some(result)
    }
}

/// A mounted v0 development volume. No encryption is provided by this format.
/// The service must acknowledge mutations only after save succeeds.
pub struct Volume<D> {
    device: D,
    current: Checkpoint,
    older: Option<Checkpoint>,
    store: MemoryStore,
    failed: bool,
}

impl<D: Device> Volume<D> {
    /// Only initialize explicitly supplied media with two blank header blocks.
    pub fn format(mut device: D) -> Result<Self, Error<D::Error>> {
        if device.blocks() < MIN_BLOCKS {
            return Err(Error::TooSmall);
        }
        let mut buf = [0; BLOCK_BYTES];
        for index in 0..2 {
            device.read(index, &mut buf).map_err(Error::Io)?;
            if buf.iter().any(|b| *b != 0) {
                return Err(Error::InUse);
            }
        }
        let mut volume = Self {
            device,
            current: Checkpoint::default(),
            older: None,
            store: MemoryStore::new(Limits::default()).map_err(|_| Error::Memory)?,
            failed: false,
        };
        volume.save()?;
        // Populate the second checkpoint as well, with a distinct sequence.
        volume.publish(volume.current)?;
        Ok(volume)
    }

    pub fn mount(mut device: D) -> Result<Self, Error<D::Error>> {
        let blocks = device.blocks();
        if blocks < MIN_BLOCKS {
            return Err(Error::TooSmall);
        }
        let mut buf = [0; BLOCK_BYTES];
        let mut headers = [None; 2];
        for (i, header) in headers.iter_mut().enumerate() {
            device.read(i as u64, &mut buf).map_err(Error::Io)?;
            *header = Checkpoint::decode(&buf, blocks, i as u64);
        }
        if headers[0].map(|h| h.sequence) < headers[1].map(|h| h.sequence) {
            headers.swap(0, 1);
        }
        for i in 0..2 {
            let Some(current) = headers[i] else { continue };
            match extent::read(&mut device, current.live) {
                Ok(store) => {
                    return Ok(Self {
                        device,
                        store,
                        current,
                        older: if i == 0 { headers[1] } else { None },
                        failed: false,
                    })
                }
                Err(Error::Corrupt) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Corrupt)
    }

    pub fn into_device(self) -> D {
        self.device
    }
    pub fn store(&self) -> Result<&MemoryStore, Error<D::Error>> {
        self.ready()?;
        Ok(&self.store)
    }
    pub fn store_mut(&mut self) -> Result<&mut MemoryStore, Error<D::Error>> {
        self.ready()?;
        Ok(&mut self.store)
    }
    fn ready(&self) -> Result<(), Error<D::Error>> {
        if self.failed {
            Err(Error::RemountRequired)
        } else {
            Ok(())
        }
    }
    fn clean(&self) -> Result<(), Error<D::Error>> {
        self.ready()?;
        if self.current.live.generation != self.store.generation() {
            return Err(Error::Dirty);
        }
        Ok(())
    }
    fn free_slot(&self) -> Result<u64, Error<D::Error>> {
        // At most two sets of live + snapshot roots can pin space. A scan
        // reaches a free slot or the end after at most 19 candidates.
        (0..(self.device.blocks() - 2) / EXTENT_BLOCKS)
            .find(|slot| {
                !core::iter::once(&self.current)
                    .chain(self.older.iter())
                    .filter(|h| h.sequence != 0)
                    .flat_map(Checkpoint::roots)
                    .any(|r| r.slot == *slot)
            })
            .ok_or(Error::Full)
    }

    fn publish(&mut self, mut next: Checkpoint) -> Result<(), Error<D::Error>> {
        next.sequence = self.current.sequence.checked_add(1).ok_or(Error::Full)?;
        let mut block = [0; BLOCK_BYTES];
        next.encode(self.device.blocks(), &mut block);
        self.failed = true;
        self.device
            .write(next.sequence % 2, &block)
            .map_err(Error::Io)?;
        self.device.flush().map_err(Error::Io)?;
        self.older = (self.current.sequence != 0).then_some(self.current);
        self.current = next;
        self.failed = false;
        Ok(())
    }

    pub fn save(&mut self) -> Result<(), Error<D::Error>> {
        self.ready()?;
        if self.store.generation() == self.current.live.generation {
            return Ok(());
        }
        // A snapshot can keep the previous live extent pinned on a small
        // volume. Mirror the current checkpoint durably before reclaiming
        // anything reachable solely through the previous checkpoint.
        let slot = match self.free_slot() {
            Err(Error::Full) if self.older.is_some() => {
                self.publish(self.current)?;
                self.free_slot()?
            }
            result => result?,
        };
        self.failed = true;
        let live = extent::write(&mut self.device, slot, &self.store)?;
        self.device.flush().map_err(Error::Io)?;
        self.publish(Checkpoint {
            live,
            ..self.current
        })
    }

    pub fn snapshots(&self) -> impl Iterator<Item = u64> + '_ {
        self.current.snapshots[..self.current.count]
            .iter()
            .map(|r| r.generation)
    }
    pub fn snapshot(&mut self) -> Result<u64, Error<D::Error>> {
        self.clean()?;
        let mut next = self.current;
        if !self
            .snapshots()
            .any(|generation| generation == next.live.generation)
        {
            // Leave space for the live generation and its successor.
            if next.count == MAX_SNAPSHOTS
                || next.count as u64 + 3 > (self.device.blocks() - 2) / EXTENT_BLOCKS
            {
                return Err(Error::Full);
            }
            next.snapshots[next.count] = next.live;
            next.count += 1;
            self.publish(next)?;
        }
        Ok(next.live.generation)
    }

    /// Read an independent session. Changes to this copy are never published.
    pub fn read_snapshot(&mut self, generation: u64) -> Result<MemoryStore, Error<D::Error>> {
        self.ready()?;
        let root = self.current.snapshots[..self.current.count]
            .iter()
            .find(|r| r.generation == generation)
            .ok_or(Error::NotFound)?;
        extent::read(&mut self.device, *root)
    }

    pub fn release(&mut self, generation: u64) -> Result<(), Error<D::Error>> {
        self.clean()?;
        let mut next = self.current;
        let i = self
            .snapshots()
            .position(|g| g == generation)
            .ok_or(Error::NotFound)?;
        next.snapshots.copy_within(i + 1..next.count, i);
        next.count -= 1;
        self.publish(next)
    }
}
