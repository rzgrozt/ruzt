//! Layout: up to 16 authenticated manifest pages at fixed positions, then
//! padded file records in increasing native object-ID order. The encrypted
//! manifest carries every exact file tag; the anchor authenticates the
//! selected checkpoint, which carries every exact manifest tag.
use super::*;
use ruzt_fs::catalog::CatalogError;

const MAGIC: &[u8; 8] = b"RZV1TREE";
const META: usize = 24;
pub(super) const MIN_MANIFEST: usize = META + 72;
const DATA_PAGES: usize = EXTENT_BLOCKS as usize - CATALOG_PAGES;
const MAX_CATALOG: usize = 32 + 128 * (40 + ruzt_fs::MAX_NAME_BYTES);

pub(super) fn write<D: Device, A>(
    device: &mut D,
    master: &MasterKey,
    slot: u64,
    store: &MemoryStore,
) -> Result<Root, Error<D::Error, A>> {
    let generation = NonZeroU64::new(store.generation()).ok_or(Error::Invalid)?;
    let catalog = Zeroizing::new(store.catalog().map_err(|_| Error::Memory)?);
    let chunks = store
        .committed_files()
        .try_fold(0usize, |n, (_, data)| {
            n.checked_add(data.len().div_ceil(BLOCK_BYTES))
        })
        .ok_or(Error::Invalid)?;
    if catalog.len() > MAX_CATALOG || chunks > DATA_PAGES {
        return Err(Error::Full);
    }
    let manifest_bytes = META + catalog.len() + chunks * 16;
    if manifest_bytes > CATALOG_PAGES * BLOCK_BYTES {
        return Err(Error::Full);
    }
    let mut manifest = Zeroizing::new(Vec::new());
    manifest
        .try_reserve_exact(manifest_bytes)
        .map_err(|_| Error::Memory)?;
    manifest.extend_from_slice(MAGIC);
    manifest.extend_from_slice(&(catalog.len() as u64).to_le_bytes());
    manifest.extend_from_slice(&(chunks as u64).to_le_bytes());
    manifest.extend_from_slice(&catalog);
    let mut root = Root {
        generation,
        slot,
        manifest_bytes,
        tags: [[0; 16]; CATALOG_PAGES],
    };
    let mut page = Zeroizing::new([0; BLOCK_BYTES]);
    let mut lba = root.data_start();
    for (info, bytes) in store.committed_files() {
        let object = NonZeroU64::new(info.id.0).ok_or(Error::Invalid)?;
        let key = master.derive_volume_file_key(object);
        for chunk in bytes.chunks(BLOCK_BYTES) {
            page[..chunk.len()].copy_from_slice(chunk);
            page[chunk.len()..].fill(0);
            let tag = key
                .seal_chunk(position(generation, lba), page.as_mut())
                .map_err(|_| Error::Invalid)?;
            device.write(lba, &page).map_err(Error::Io)?;
            lba += 1;
            manifest.extend_from_slice(&tag);
        }
    }
    let base = root.data_start() - CATALOG_PAGES as u64;
    for (index, (data, tag)) in manifest
        .chunks(BLOCK_BYTES)
        .zip(root.tags.iter_mut())
        .enumerate()
    {
        let lba = base + index as u64;
        page[..data.len()].copy_from_slice(data);
        page[data.len()..].fill(0);
        *tag = master
            .seal_metadata(Metadata::Catalog, position(generation, lba), page.as_mut())
            .map_err(|_| Error::Invalid)?;
        device.write(lba, &page).map_err(Error::Io)?;
    }
    Ok(root)
}

pub(super) fn read<D: Device, A>(
    device: &mut D,
    master: &MasterKey,
    root: Root,
) -> Result<MemoryStore, Error<D::Error, A>> {
    let mut manifest = Zeroizing::new(Vec::new());
    manifest
        .try_reserve_exact(root.manifest_bytes)
        .map_err(|_| Error::Memory)?;
    let mut page = Zeroizing::new([0; BLOCK_BYTES]);
    let base = root.data_start() - CATALOG_PAGES as u64;
    for (i, tag) in root
        .tags
        .iter()
        .take(root.manifest_bytes.div_ceil(BLOCK_BYTES))
        .enumerate()
    {
        let lba = base + i as u64;
        device.read(lba, &mut page).map_err(Error::Io)?;
        master
            .open_metadata(
                Metadata::Catalog,
                position(root.generation, lba),
                tag,
                page.as_mut(),
            )
            .map_err(|_| Error::Authentication)?;
        let n = (root.manifest_bytes - manifest.len()).min(BLOCK_BYTES);
        if page[n..].iter().any(|&b| b != 0) {
            return Err(Error::Invalid);
        }
        manifest.extend_from_slice(&page[..n]);
    }
    if &manifest[..8] != MAGIC {
        return Err(Error::Invalid);
    }
    let catalog = usize::try_from(word(&manifest[8..])).map_err(|_| Error::Invalid)?;
    let chunks = usize::try_from(word(&manifest[16..])).map_err(|_| Error::Invalid)?;
    if !(72..=MAX_CATALOG).contains(&catalog)
        || chunks > DATA_PAGES
        || manifest.len() != META + catalog + chunks * 16
    {
        return Err(Error::Invalid);
    }
    let mut tags = manifest[META + catalog..].chunks_exact(16);
    let mut lba = root.data_start();
    let store = MemoryStore::restore(
        Limits::default(),
        &manifest[META..META + catalog],
        |info, dest| {
            let object = NonZeroU64::new(info.id.0).ok_or(Error::Invalid)?;
            let key = master.derive_volume_file_key(object);
            for bytes in dest.chunks_mut(BLOCK_BYTES) {
                let tag: &RecordTag = tags
                    .next()
                    .and_then(|t| t.try_into().ok())
                    .ok_or(Error::Invalid)?;
                device.read(lba, &mut page).map_err(Error::Io)?;
                key.open_chunk(position(root.generation, lba), tag, page.as_mut())
                    .map_err(|_| Error::Authentication)?;
                if page[bytes.len()..].iter().any(|&b| b != 0) {
                    return Err(Error::Invalid);
                }
                bytes.copy_from_slice(&page[..bytes.len()]);
                lba += 1;
            }
            Ok(())
        },
    )
    .map_err(|error| match error {
        CatalogError::Memory => Error::Memory,
        CatalogError::Payload(error) => error,
        _ => Error::Invalid,
    })?;
    if tags.next().is_some() || store.generation() != root.generation.get() {
        return Err(Error::Invalid);
    }
    Ok(store)
}
