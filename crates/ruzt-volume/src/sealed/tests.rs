use super::*;
use alloc::collections::BTreeMap;
use rand_core::OsRng;
use ruzt_fs::{Kind, ObjectId};

#[derive(Clone, Default)]
struct Disk {
    stable: BTreeMap<u64, Block>,
    pending: BTreeMap<u64, Block>,
    count: usize,
    fail: Option<usize>,
    tear: usize,
}
impl Disk {
    fn step(&mut self) -> bool {
        self.count += 1;
        self.fail == Some(self.count)
    }
    fn crash(mut self) -> Self {
        self.pending.clear();
        self.count = 0;
        self.fail = None;
        self
    }
}
impl Device for Disk {
    type Error = ();
    fn blocks(&self) -> u64 {
        MIN_BLOCKS + 3 * EXTENT_BLOCKS
    }
    fn read(&mut self, pos: u64, out: &mut Block) -> Result<(), ()> {
        assert!(pos < self.blocks());
        *out = self
            .pending
            .get(&pos)
            .or_else(|| self.stable.get(&pos))
            .copied()
            .unwrap_or([0; BLOCK_BYTES]);
        Ok(())
    }
    fn write(&mut self, pos: u64, bytes: &Block) -> Result<(), ()> {
        assert!(pos < self.blocks());
        if self.step() {
            self.stable.entry(pos).or_insert([0; BLOCK_BYTES])[..self.tear]
                .copy_from_slice(&bytes[..self.tear]);
            return Err(());
        }
        self.pending.insert(pos, *bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        if self.step() {
            for (&pos, block) in &self.pending {
                self.stable.entry(pos).or_insert([0; BLOCK_BYTES])[..self.tear]
                    .copy_from_slice(&block[..self.tear]);
            }
            return Err(());
        }
        self.stable.append(&mut self.pending);
        Ok(())
    }
}
#[derive(Clone, Copy, Default)]
struct TestAnchor(Option<Commitment>, Option<bool>);
impl Anchor for TestAnchor {
    type Error = ();
    fn load(&mut self) -> Result<Option<Commitment>, ()> {
        Ok(self.0)
    }
    fn publish(&mut self, expected: Option<Commitment>, next: Commitment) -> Result<(), ()> {
        assert_eq!(self.0, expected);
        if self.1 == Some(false) {
            return Err(());
        }
        self.0 = Some(next);
        if self.1.is_some() {
            Err(())
        } else {
            Ok(())
        }
    }
}
fn change(s: &mut MemoryStore, bytes: &[u8]) {
    let docs = s.lookup(s.root(), "Sensitive folder").unwrap_or_else(|_| {
        s.create(s.root(), "Sensitive folder", Kind::Folder)
            .unwrap()
    });
    let f = s
        .lookup(docs, "very private memo")
        .unwrap_or_else(|_| s.create(docs, "very private memo", Kind::File).unwrap());
    let e = s.begin_edit(f, s.info(f).unwrap().version).unwrap();
    s.edit_resize(e, 0).unwrap();
    s.edit_write(e, 0, bytes).unwrap();
    s.commit(e).unwrap();
}
fn verify(s: &MemoryStore, expected_id: u64, version: u64, bytes: &[u8]) {
    let docs = s.lookup(s.root(), "Sensitive folder").unwrap();
    let f = s.lookup(docs, "very private memo").unwrap();
    let info = s.info(f).unwrap();
    assert_eq!((info.id.0, info.version), (expected_id, version));
    let mut actual = alloc::vec![0; bytes.len()];
    assert_eq!(s.read(f, 0, &mut actual), Ok((bytes.len(), version)));
    assert_eq!(&actual[..], bytes);
}
fn volume() -> Volume<Disk, TestAnchor> {
    let key = MasterKey::generate(&mut OsRng).unwrap();
    let mut v = Volume::format(Disk::default(), TestAnchor::default(), key).unwrap();
    change(v.store_mut().unwrap(), b"sensitive under encryption");
    let s = v.store_mut().unwrap();
    s.create(s.root(), "unrelated empty file", Kind::File)
        .unwrap();
    v.save().unwrap();
    v
}
#[test]
fn hierarchy_payload_snapshot_and_identity_are_recovered_without_cleartext() {
    let mut v = volume();
    let snap = v.snapshot().unwrap();
    let bytes = alloc::vec![0x37; 8701];
    change(v.store_mut().unwrap(), &bytes);
    v.save().unwrap();
    let (disk, anchor, key) = v.into_components();
    for block in disk.stable.values() {
        for text in [
            &b"Sensitive folder"[..],
            &b"very private memo"[..],
            &b"sensitive under encryption"[..],
            &[0x37; 32],
        ] {
            assert!(!block.windows(text.len()).any(|window| window == text));
        }
    }
    let mut v = Volume::mount(disk.crash(), anchor, key).unwrap();
    verify(v.store().unwrap(), 3, 3, &bytes);
    assert_eq!(
        v.store()
            .unwrap()
            .lookup(v.store().unwrap().root(), "unrelated empty file")
            .unwrap()
            .object_id(),
        ObjectId(4)
    );
    verify(
        &v.read_snapshot(snap).unwrap(),
        3,
        2,
        b"sensitive under encryption",
    );
    let s = v.store_mut().unwrap();
    s.remove(s.root(), "unrelated empty file").unwrap();
    let next = s.create(s.root(), "a different file", Kind::File).unwrap();
    assert_eq!(next.object_id(), ObjectId(5));
    assert_eq!(v.snapshot(), Err(Error::Dirty));
    v.save().unwrap();
    v.release(snap).unwrap();
    let (disk, anchor, key) = v.into_components();
    let mut v = Volume::mount(disk.crash(), anchor, key).unwrap();
    assert!(matches!(v.read_snapshot(snap), Err(Error::NotFound)));
}
#[test]
fn disk_failure_at_each_write_and_flush_preserves_exact_anchored_version() {
    let v = volume();
    let (original, anchor, mut key) = v.into_components();
    let new = alloc::vec![47;9001];
    let mut attempted = Volume::mount(original.clone().crash(), anchor, key).unwrap();
    change(attempted.store_mut().unwrap(), &new);
    attempted.save().unwrap();
    let (disk, _, got) = attempted.into_components();
    key = got;
    assert_eq!(disk.count, 7); // 3 data, 1 manifest, 1 flush, 1 checkpoint, 1 flush.
    for cut in 1..=disk.count {
        for tear in [0, 1, 511, 2048, 4095, 4096] {
            let mut disk = original.clone().crash();
            disk.fail = Some(cut);
            disk.tear = tear;
            let mut v = Volume::mount(disk, anchor, key).unwrap();
            change(v.store_mut().unwrap(), &new);
            assert_eq!(v.save(), Err(Error::Io(())));
            assert!(matches!(v.store(), Err(Error::RemountRequired)));
            let (disk, still_anchor, got) = v.into_components();
            assert_eq!(still_anchor.0, anchor.0);
            let recovered = Volume::mount(disk.crash(), still_anchor, got).unwrap();
            verify(
                recovered.store().unwrap(),
                3,
                2,
                b"sensitive under encryption",
            );
            (_, _, key) = recovered.into_components();
        }
    }
}
#[test]
fn uncertain_anchor_revokes_access_and_requires_reading_actual_commitment() {
    for persisted in [false, true] {
        let mut v = volume();
        v.anchor.1 = Some(persisted);
        change(v.store_mut().unwrap(), b"next");
        assert_eq!(v.save(), Err(Error::Anchor(())));
        assert_eq!(v.commitment(), Err(Error::RemountRequired));
        let (disk, anchor, key) = v.into_components();
        let v = Volume::mount(disk.crash(), anchor, key).unwrap();
        if persisted {
            verify(v.store().unwrap(), 3, 3, b"next");
        } else {
            verify(v.store().unwrap(), 3, 2, b"sensitive under encryption");
        }
    }
}
#[test]
fn reject_tampered_catalog_data_checkpoint_and_unauthorized_rollback() {
    let mut v = volume();
    let older = v.commitment().unwrap();
    change(v.store_mut().unwrap(), b"second authenticated candidate");
    v.save().unwrap();
    let selected = v.checkpoint.live;
    let expected = v.commitment().unwrap();
    let (disk, anchor, key) = v.into_components();
    assert!(matches!(
        Volume::mount(
            disk.clone(),
            anchor,
            MasterKey::generate(&mut OsRng).unwrap()
        ),
        Err(Error::Authentication)
    ));
    let mut key = Some(key);
    // Errors consume master; recreate separate fixtures for the independent bit flips.
    for case in 0..3 {
        let v = volume();
        let root = v.checkpoint.live;
        let seq = v.commitment().unwrap().seq;
        let (mut tampered, anchor, master) = v.into_components();
        let block = match case {
            0 => seq.get() % 2,
            1 => root.data_start() - CATALOG_PAGES as u64,
            _ => root.data_start(),
        };
        tampered.stable.get_mut(&block).unwrap()[100] ^= 0x10;
        assert!(matches!(
            Volume::mount(tampered, anchor, master),
            Err(Error::Authentication)
        ));
    }
    let mut rollback = disk;
    let root_lba = expected.seq.get() % 2;
    rollback.stable.remove(&root_lba);
    assert!(rollback.stable.contains_key(&(older.seq.get() % 2)));
    assert!(rollback.stable.contains_key(&selected.data_start()));
    assert!(matches!(
        Volume::mount(rollback, anchor, key.take().unwrap()),
        Err(Error::Authentication)
    ));
}

#[test]
fn different_candidates_at_the_same_coordinates_cannot_be_mixed() {
    let v = volume();
    let (base, anchor, key) = v.into_components();
    let mut first = Volume::mount(base.clone().crash(), anchor, key).unwrap();
    change(first.store_mut().unwrap(), b"candidate alpha");
    first.save().unwrap();
    let root = first.checkpoint.live;
    let (first_disk, first_anchor, key) = first.into_components();
    let mut second = Volume::mount(base.crash(), anchor, key).unwrap();
    change(second.store_mut().unwrap(), b"candidate bravo");
    second.save().unwrap();
    assert_eq!(second.checkpoint.live.slot, root.slot);
    assert_eq!(second.checkpoint.live.generation, root.generation);
    let (second_disk, _, key) = second.into_components();
    let mut first_disk = first_disk.crash();
    first_disk
        .stable
        .insert(root.data_start(), second_disk.stable[&root.data_start()]);
    assert!(matches!(
        Volume::mount(first_disk, first_anchor, key),
        Err(Error::Authentication)
    ));
}

#[test]
fn maximum_catalog_and_fragmented_payload_survive_under_bounded_extent() {
    let key = MasterKey::generate(&mut OsRng).unwrap();
    let mut v = Volume::format(Disk::default(), TestAnchor::default(), key).unwrap();
    let mut total = 0;
    for i in 0..127 {
        let mut name = alloc::format!("{i:04}");
        name.extend(core::iter::repeat_n('x', 251));
        let store = v.store_mut().unwrap();
        let file = store.create(store.root(), &name, Kind::File).unwrap();
        let edit = store.begin_edit(file, 1).unwrap();
        // Saturate both the total bytes and almost all padded file slots.
        let remaining = 512 * 1024 - total;
        let bytes = if i < 126 { 4097 } else { remaining };
        assert!(bytes > 0 && bytes <= 64 * 1024);
        store
            .edit_write(edit, 0, &alloc::vec![i as u8;bytes])
            .unwrap();
        total += bytes;
        store.commit(edit).unwrap();
    }
    assert_eq!(total, 512 * 1024);
    v.save().unwrap();
    let (disk, anchor, key) = v.into_components();
    let v = Volume::mount(disk.crash(), anchor, key).unwrap();
    assert_eq!(
        v.store()
            .unwrap()
            .committed_files()
            .map(|(i, _)| i.bytes)
            .sum::<u64>(),
        total as u64
    );
    for (i, (info, bytes)) in v.store().unwrap().committed_files().enumerate() {
        assert_eq!(info.id.0, i as u64 + 2);
        assert!(bytes.iter().all(|&b| b == i as u8));
    }
}
