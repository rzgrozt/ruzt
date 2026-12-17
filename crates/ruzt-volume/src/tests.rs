use super::*;
use alloc::{collections::BTreeMap, vec, vec::Vec};
use ruzt_fs::Kind;

#[derive(Clone, Default)]
struct Disk {
    stable: BTreeMap<u64, Block>,
    queued: BTreeMap<u64, Block>,
    steps: usize,
    fail: Option<usize>,
    tear: usize,
    extra: u64,
}

impl Disk {
    fn step(&mut self) -> bool {
        self.steps += 1;
        self.fail == Some(self.steps)
    }
    fn crash(mut self) -> Self {
        self.queued.clear();
        self.fail = None;
        self.steps = 0;
        self
    }
}
impl Device for Disk {
    type Error = ();
    fn blocks(&self) -> u64 {
        MIN_BLOCKS + self.extra * EXTENT_BLOCKS
    }
    fn read(&mut self, index: u64, out: &mut Block) -> Result<(), ()> {
        assert!(index < self.blocks());
        *out = self
            .queued
            .get(&index)
            .or_else(|| self.stable.get(&index))
            .copied()
            .unwrap_or([0; BLOCK_BYTES]);
        Ok(())
    }
    fn write(&mut self, index: u64, data: &Block) -> Result<(), ()> {
        assert!(index < self.blocks());
        if self.step() {
            self.stable.entry(index).or_insert([0; BLOCK_BYTES])[..self.tear]
                .copy_from_slice(&data[..self.tear]);
            return Err(());
        }
        self.queued.insert(index, *data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        if self.step() {
            for (&index, block) in &self.queued {
                self.stable.entry(index).or_insert([0; BLOCK_BYTES])[..self.tear]
                    .copy_from_slice(&block[..self.tear]);
            }
            return Err(());
        }
        self.stable.append(&mut self.queued);
        Ok(())
    }
}

fn edit(v: &mut Volume<Disk>, bytes: &[u8]) {
    let s = v.store_mut().unwrap();
    let root = s.root();
    let file = s
        .lookup(root, "doc")
        .unwrap_or_else(|_| s.create(root, "doc", Kind::File).unwrap());
    let edit = s.begin_edit(file, s.info(file).unwrap().version).unwrap();
    s.edit_resize(edit, 0).unwrap();
    s.edit_write(edit, 0, bytes).unwrap();
    s.commit(edit).unwrap();
}

fn contents(s: &MemoryStore) -> Vec<u8> {
    let f = s.lookup(s.root(), "doc").unwrap();
    let mut bytes = vec![0; s.info(f).unwrap().bytes as usize];
    assert_eq!(s.read(f, 0, &mut bytes).unwrap().0, bytes.len());
    bytes
}

fn baseline() -> Disk {
    let mut volume = Volume::format(Disk::default()).unwrap();
    edit(&mut volume, b"original");
    volume.save().unwrap();
    volume.into_device().crash()
}

#[test]
fn every_write_and_barrier_recovers_one_complete_version() {
    let disk = baseline();
    let new = vec![73; 9000];
    let mut ok = Volume::mount(disk.clone()).unwrap();
    edit(&mut ok, &new);
    ok.save().unwrap();
    let steps = ok.device.steps;
    assert_eq!(steps, 6); // Three data writes, flush, checkpoint, flush.
    assert_eq!(
        contents(
            Volume::mount(ok.into_device().crash())
                .unwrap()
                .store()
                .unwrap()
        ),
        new
    );
    for step in 1..=steps {
        for tear in [0, 1, 512, 2048, BLOCK_BYTES - 1, BLOCK_BYTES] {
            let mut disk = disk.clone();
            disk.fail = Some(step);
            disk.tear = tear;
            let mut volume = Volume::mount(disk).unwrap();
            edit(&mut volume, &new);
            assert_eq!(volume.save(), Err(Error::Io(())));
            assert_eq!(volume.save(), Err(Error::RemountRequired));
            let restored = Volume::mount(volume.into_device().crash()).unwrap();
            let bytes = contents(restored.store().unwrap());
            if step < 5 || tear < 4095 {
                assert_eq!(bytes, b"original")
            } else {
                assert!(bytes == new || bytes == b"original")
            }
        }
    }
}

#[test]
fn corrupt_live_data_falls_back_and_damaged_both_roots_fail_closed() {
    let mut v = Volume::mount(baseline()).unwrap();
    edit(&mut v, &vec![9; 5000]);
    v.save().unwrap();
    let leaf = 2 + v.current.live.slot * EXTENT_BLOCKS;
    let latest = v.current.sequence % 2;
    let disk = v.into_device().crash();
    for (index, byte) in [
        (latest, 8),
        (leaf, 0),
        (leaf + 1, 11),
        (leaf + 1, BLOCK_BYTES - 1),
    ] {
        let mut damaged = disk.clone();
        damaged.stable.get_mut(&index).unwrap()[byte] ^= 1;
        let old = Volume::mount(damaged).unwrap();
        assert_eq!(contents(old.store().unwrap()), b"original");
        let mut damaged = old.into_device();
        damaged.stable.get_mut(&(1 - latest)).unwrap()[0] ^= 1;
        assert!(matches!(Volume::mount(damaged), Err(Error::Corrupt)));
    }
}

#[test]
fn retained_generations_are_pinned_until_released() {
    let mut v = Volume::mount(baseline()).unwrap();
    let generation = v.snapshot().unwrap();
    assert_eq!(v.snapshot().unwrap(), generation);
    for i in 0..12 {
        edit(&mut v, &[i; 77]);
        assert_eq!(v.snapshot(), Err(Error::Dirty));
        v.save().unwrap();
        v = Volume::mount(v.into_device().crash()).unwrap();
        assert_eq!(contents(&v.read_snapshot(generation).unwrap()), b"original");
        assert_eq!(contents(v.store().unwrap()), [i; 77]);
    }
    v.release(generation).unwrap();
    assert!(matches!(v.read_snapshot(generation), Err(Error::NotFound)));
    edit(&mut v, b"released");
    v.save().unwrap();
    let v = Volume::mount(v.into_device().crash()).unwrap();
    assert_eq!(v.snapshots().count(), 0);
    assert_eq!(contents(v.store().unwrap()), b"released");
}

#[test]
fn format_rejects_existing_media_and_mount_never_formats() {
    assert!(matches!(Volume::format(baseline()), Err(Error::InUse)));
    assert!(matches!(
        Volume::mount(Disk::default()),
        Err(Error::Corrupt)
    ));
}

#[test]
fn interrupted_reclamation_keeps_snapshot_and_current_data_intact() {
    let mut v = Volume::mount(baseline()).unwrap();
    let generation = v.snapshot().unwrap();
    edit(&mut v, b"second");
    v.save().unwrap();
    assert_eq!(v.snapshot(), Err(Error::Full));
    edit(&mut v, b"third");
    v.save().unwrap();
    assert_eq!(v.free_slot(), Err(Error::Full));
    let disk = v.into_device().crash();
    for step in 1..=6 {
        for tear in [0, 512, 4096] {
            let mut v = Volume::mount(disk.clone()).unwrap();
            v.device.fail = Some(step);
            v.device.tear = tear;
            edit(&mut v, b"fourth");
            assert_eq!(v.save(), Err(Error::Io(())));
            let mut recovered = Volume::mount(v.into_device().crash()).unwrap();
            assert_eq!(
                contents(&recovered.read_snapshot(generation).unwrap()),
                b"original"
            );
            let data = contents(recovered.store().unwrap());
            assert!(data == b"third" || data == b"fourth");
        }
    }
}

#[test]
fn snapshot_limit_and_reclamation_survive_remount() {
    let mut v = Volume::format(Disk {
        extra: 9,
        ..Disk::default()
    })
    .unwrap();
    for i in 0..MAX_SNAPSHOTS {
        edit(&mut v, &[i as u8]);
        v.save().unwrap();
        v.snapshot().unwrap();
    }
    edit(&mut v, b"current");
    v.save().unwrap();
    assert_eq!(v.snapshot(), Err(Error::Full));
    let mut v = Volume::mount(v.into_device().crash()).unwrap();
    let generations = v.snapshots().collect::<Vec<_>>();
    assert_eq!(generations.len(), MAX_SNAPSHOTS);
    for (i, g) in generations.into_iter().enumerate() {
        assert_eq!(contents(&v.read_snapshot(g).unwrap()), [i as u8]);
        v.release(g).unwrap();
    }
    assert_eq!(v.snapshots().count(), 0);
    v.snapshot().unwrap();
}
