//! A two-level hash tree. Each leaf covers an entire zero-padded block.
//! The root binds their order, the catalog boundary and logical length.
use super::*;
use alloc::vec::Vec;
use ruzt_fs::catalog::CatalogError;

fn tree(root: Root) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(b"RuztFS v0 extent");
    for n in [root.generation, root.slot, root.catalog, root.bytes] {
        hash.update(n.to_le_bytes());
    }
    hash
}

pub(super) fn write<D: Device>(
    device: &mut D,
    slot: u64,
    store: &MemoryStore,
) -> Result<Root, Error<D::Error>> {
    let catalog = store.catalog().map_err(|_| Error::Memory)?;
    let mut root = Root {
        generation: store.generation(),
        slot,
        catalog: catalog.len() as u64,
        bytes: catalog.len() as u64
            + store
                .committed_files()
                .map(|(info, _)| info.bytes)
                .sum::<u64>(),
        ..Root::default()
    };
    if root.bytes > EXTENT_BLOCKS * BLOCK_BYTES as u64 {
        return Err(Error::Full);
    }
    let mut hash = tree(root);
    let mut block = [0; BLOCK_BYTES];
    let mut used = 0;
    let mut sector = 2 + slot * EXTENT_BLOCKS;
    for mut part in
        core::iter::once(catalog.as_slice()).chain(store.committed_files().map(|(_, bytes)| bytes))
    {
        while !part.is_empty() {
            let n = part.len().min(BLOCK_BYTES - used);
            block[used..used + n].copy_from_slice(&part[..n]);
            part = &part[n..];
            used += n;
            if used == BLOCK_BYTES {
                hash.update(Sha256::digest(block));
                device.write(sector, &block).map_err(Error::Io)?;
                sector += 1;
                used = 0;
            }
        }
    }
    if used != 0 {
        block[used..].fill(0);
        hash.update(Sha256::digest(block));
        device.write(sector, &block).map_err(Error::Io)?;
    }
    root.digest = hash.finalize().into();
    Ok(root)
}

pub(super) fn read<D: Device>(device: &mut D, root: Root) -> Result<MemoryStore, Error<D::Error>> {
    let mut hash = tree(root);
    let mut block = [0; BLOCK_BYTES];
    let mut pos = 0u64;
    let mut consume = |mut dest: &mut [u8]| -> Result<(), Error<D::Error>> {
        if dest.len() as u64 > root.bytes - pos {
            return Err(Error::Corrupt);
        }
        while !dest.is_empty() {
            let offset = pos as usize % BLOCK_BYTES;
            if offset == 0 {
                let sector = 2 + root.slot * EXTENT_BLOCKS + pos / BLOCK_BYTES as u64;
                device.read(sector, &mut block).map_err(Error::Io)?;
                hash.update(Sha256::digest(block));
            }
            let n = dest.len().min(BLOCK_BYTES - offset);
            dest[..n].copy_from_slice(&block[offset..offset + n]);
            pos += n as u64;
            dest = &mut dest[n..];
        }
        Ok(())
    };
    let mut catalog = Vec::new();
    catalog
        .try_reserve_exact(root.catalog as usize)
        .map_err(|_| Error::Memory)?;
    catalog.resize(root.catalog as usize, 0);
    consume(&mut catalog)?;
    let store = MemoryStore::restore(Limits::default(), &catalog, |_, dest| consume(dest))
        .map_err(|error| match error {
            CatalogError::Payload(e) => e,
            CatalogError::Memory => Error::Memory,
            _ => Error::Corrupt,
        })?;
    if store.generation() != root.generation
        || pos != root.bytes
        || hash.finalize()[..] != root.digest
    {
        return Err(Error::Corrupt);
    }
    Ok(store)
}
