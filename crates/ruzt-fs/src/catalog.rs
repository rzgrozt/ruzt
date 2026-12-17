//! RuztFS object catalog, version 1. The storage layer must authenticate the
//! catalog and each file extent separately. Runtime authority, leases and
//! uncommitted edits never enter this representation.
use super::{copy_bytes, Data, Error, Info, Limits, MemoryStore, Name, Object, ObjectId};
use alloc::vec::Vec;

const MAGIC: &[u8; 8] = b"RUZTOBJ\x01";
const HEADER: usize = 32;
const RECORD: usize = 40;

#[derive(Debug, Eq, PartialEq)]
pub enum CatalogError<E> {
    Invalid,
    Limit,
    Memory,
    Payload(E),
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, bytes: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(bytes)?;
        self.0 = rest;
        Some(part)
    }
    fn word(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

impl MemoryStore {
    /// Serialized metadata in increasing ID order. The payload layer can
    /// walk committed_files in the same order without copying file contents.
    pub fn catalog(&self) -> Result<Vec<u8>, Error> {
        let size = self.objects.iter().try_fold(HEADER, |sum, object| {
            sum.checked_add(RECORD + object.name.as_str().len())
                .ok_or(Error::Bounds)
        })?;
        let mut out = Vec::new();
        out.try_reserve_exact(size).map_err(|_| Error::NoMemory)?;
        out.extend_from_slice(MAGIC);
        for word in [self.generation, self.next_object, self.objects.len() as u64] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        for object in &self.objects {
            for word in [
                object.id.0,
                object.parent.map_or(0, |id| id.0),
                object.version,
                object.info().bytes,
            ] {
                out.extend_from_slice(&word.to_le_bytes());
            }
            out.push(match object.data {
                Data::File(_) => 1,
                Data::Folder => 2,
            });
            out.push(object.name.len);
            out.extend_from_slice(&[0; 6]);
            out.extend_from_slice(object.name.as_str().as_bytes());
        }
        Ok(out)
    }

    /// Storage-side view of committed file data. The owner of the store
    /// already has root authority. Never expose this iterator through RPC.
    pub fn committed_files(&self) -> impl Iterator<Item = (Info, &[u8])> {
        self.objects.iter().filter_map(|object| match &object.data {
            Data::File(bytes) => Some((object.info(), bytes.as_slice())),
            Data::Folder => None,
        })
    }

    /// Restore an independently authenticated catalog into a fresh session.
    /// Validate all metadata and memory charges before invoking the payload
    /// reader. A failed reader discards the entire unpublished store.
    pub fn restore<E>(
        limits: Limits,
        catalog: &[u8],
        mut load: impl FnMut(Info, &mut [u8]) -> Result<(), E>,
    ) -> Result<Self, CatalogError<E>> {
        use CatalogError::{Invalid, Limit, Memory, Payload};
        let mut input = Cursor(catalog);
        if input.take(8) != Some(MAGIC.as_slice()) {
            return Err(Invalid);
        }
        let generation = input.word().ok_or(Invalid)?;
        let next = input.word().ok_or(Invalid)?;
        let count = usize::try_from(input.word().ok_or(Invalid)?).map_err(|_| Limit)?;
        if generation == 0
            || next < 2
            || next - 1 > generation
            || count == 0
            || count > input.0.len() / RECORD
        {
            return Err(Invalid);
        }
        if count > limits.objects {
            return Err(Limit);
        }
        let mut store = Self::new(limits).map_err(|error| {
            if error == Error::NoMemory {
                Memory
            } else {
                Limit
            }
        })?;
        let root_name = store.objects[0].name;
        store.objects.clear();
        store.generation = generation;
        store.next_object = next;
        let mut remaining = limits.total_bytes;
        // Every allocated ID after the root costs one creation. Every gap
        // costs one removal, and every committed save costs one mutation.
        let removed = (next - 1).checked_sub(count as u64).ok_or(Invalid)?;
        let mut save_budget = (generation - (next - 1))
            .checked_sub(removed)
            .ok_or(Invalid)?;
        let mut version_budget = generation - 1;
        let mut previous = 0;
        for i in 0..count {
            let id = input.word().ok_or(Invalid)?;
            let parent = ObjectId(input.word().ok_or(Invalid)?);
            let version = input.word().ok_or(Invalid)?;
            let bytes = usize::try_from(input.word().ok_or(Invalid)?).map_err(|_| Limit)?;
            let flags = input.take(8).ok_or(Invalid)?;
            let raw = input.take(flags[1] as usize).ok_or(Invalid)?;
            if id <= previous
                || id >= next
                || version == 0
                || version > generation
                || flags[2..] != [0; 6]
            {
                return Err(Invalid);
            }
            version_budget = version_budget.checked_sub(version - 1).ok_or(Invalid)?;
            previous = id;
            let name = if i == 0 {
                if id != 1 || parent.0 != 0 || flags[0] != 2 || !raw.is_empty() {
                    return Err(Invalid);
                }
                root_name
            } else {
                let name = Name::new(core::str::from_utf8(raw).map_err(|_| Invalid)?)
                    .map_err(|_| Invalid)?;
                // With creation-ordered IDs and no cross-folder moves, every
                // parent must already be a reachable folder in this catalog.
                if !store
                    .objects
                    .iter()
                    .any(|obj| obj.id == parent && matches!(obj.data, Data::Folder))
                    || store.child(parent, name).is_ok()
                {
                    return Err(Invalid);
                }
                name
            };
            let data = match flags[0] {
                1 => {
                    if bytes != 0 && version == 1 {
                        return Err(Invalid);
                    }
                    save_budget = save_budget.checked_sub(version - 1).ok_or(Invalid)?;
                    if bytes > limits.file_bytes || bytes > remaining {
                        return Err(Limit);
                    }
                    let buffer = copy_bytes(&[], bytes).map_err(|_| Memory)?;
                    remaining = remaining.checked_sub(buffer.capacity()).ok_or(Limit)?;
                    Data::File(buffer)
                }
                2 if bytes == 0 => Data::Folder,
                _ => return Err(Invalid),
            };
            store.objects.push(Object {
                id: ObjectId(id),
                parent: (i != 0).then_some(parent),
                name,
                version,
                data,
            });
        }
        if !input.0.is_empty() {
            return Err(Invalid);
        }
        for folder in store
            .objects
            .iter()
            .filter(|obj| matches!(obj.data, Data::Folder))
        {
            let children = store
                .objects
                .iter()
                .filter(|obj| obj.parent == Some(folder.id))
                .count();
            if children as u64 >= folder.version {
                return Err(Invalid);
            }
        }
        for object in &mut store.objects {
            let info = object.info();
            if let Data::File(data) = &mut object.data {
                load(info, data).map_err(Payload)?;
            }
        }
        Ok(store)
    }
}
