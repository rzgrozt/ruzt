extern crate std;
use super::*;
use rand_core::{OsRng, TryRngCore};
use std::{vec, vec::Vec};

fn name(value: &str) -> Name {
    Name::new(value).unwrap()
}

#[derive(Clone)]
struct Disk {
    stable: Vec<Block>,
    pending: Vec<Option<Block>>,
    ops: usize,
    read_error: Option<u64>,
    fail: Option<(usize, usize, usize)>, // operation, prefix length, persistence mask for bank
}
impl Disk {
    fn new() -> Self {
        Self {
            stable: vec![[0; BLOCK_BYTES]; 6],
            pending: vec![None; 6],
            ops: 0,
            read_error: None,
            fail: None,
        }
    }
    fn operation(&mut self) -> Result<(), ()> {
        self.ops += 1;
        if let Some((op, prefix, mask)) = self.fail {
            if self.ops == op {
                for (i, entry) in self.pending.iter_mut().enumerate() {
                    if let Some(block) = entry.take() {
                        if mask & (1 << (i % 3)) != 0 {
                            self.stable[i][..prefix].copy_from_slice(&block[..prefix]);
                        }
                    }
                }
                return Err(());
            }
        }
        Ok(())
    }
    fn reboot(&mut self) {
        self.pending.fill(None);
        self.ops = 0;
        self.fail = None;
        self.read_error = None;
    }
}
impl Device for Disk {
    type Error = ();
    fn blocks(&self) -> u64 {
        self.stable.len() as u64
    }
    fn read(&mut self, i: u64, out: &mut Block) -> Result<(), ()> {
        if self.read_error == Some(i) {
            return Err(());
        }
        let idx = i as usize;
        *out = *self.pending[idx].as_ref().unwrap_or(&self.stable[idx]);
        Ok(())
    }
    fn write(&mut self, i: u64, block: &Block) -> Result<(), ()> {
        self.pending[i as usize] = Some(*block);
        self.operation()
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.operation()?;
        for (to, from) in self.stable.iter_mut().zip(&mut self.pending) {
            if let Some(block) = from.take() {
                *to = block;
            }
        }
        Ok(())
    }
}

fn base() -> (Disk, MasterKey, Commitment) {
    let mut d = Disk::new();
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let first = stage_first(
        &mut d,
        &master,
        &mut OsRng,
        NonZeroU64::MIN,
        name("first"),
        b"AAAAAAAAAAAA",
    )
    .unwrap();
    let second = stage_next(&mut d, &master, first, name("second"), b"BBBBBBBBBBBB").unwrap();
    d.reboot();
    (d, master, second)
}

#[test]
fn all_write_and_flush_cuts_preserve_current_anchor_and_never_open_a_mixed_candidate() {
    let (base, master, old) = base();
    let data = b"the third generation";
    let mut healthy = base.clone();
    let candidate = stage_next(&mut healthy, &master, old, name("third"), data).unwrap();
    assert_eq!(healthy.ops, 5);
    let next_bank = pos(candidate.sequence, 0).index as usize;
    for op in 1..=5 {
        for prefix in [0, 1, 511, 512, 2048, BLOCK_BYTES - 1, BLOCK_BYTES] {
            for mask in 0..8 {
                let mut d = base.clone();
                d.fail = Some((op, prefix, mask));
                assert_eq!(
                    stage_next(&mut d, &master, old, name("third"), data),
                    Err(Error::Io(()))
                );
                d.reboot();
                let restored = open(&mut d, &master, old).unwrap();
                assert_eq!(restored.contents(), b"BBBBBBBBBBBB");
                assert_eq!(restored.name.as_str(), "second");
                // An ambiguous flush may have actually completed. No candidate was
                // returned to publish. A known reference can open only a byte-complete tree.
                let complete =
                    d.stable[next_bank..next_bank + 3] == healthy.stable[next_bank..next_bank + 3];
                let got = open(&mut d, &master, candidate);
                assert_eq!(got.is_ok(), complete, "op {op} prefix {prefix} mask {mask}");
                if let Ok(doc) = got {
                    assert_eq!(doc.contents(), data);
                    assert_eq!(doc.name.as_str(), "third");
                }
            }
        }
    }
}

#[test]
fn no_scan_or_plaintext_fallback_on_anchor_or_media_damage() {
    let (d, master, old) = base();
    for i in 0..ANCHOR_BYTES {
        let mut b = old.encode();
        b[i] ^= 1;
        if let Some(wrong) = Commitment::from_trusted_bytes(&b) {
            assert!(
                open(&mut d.clone(), &master, wrong).is_err(),
                "anchor byte {i}"
            );
        }
    }
    assert!(Commitment::from_trusted_bytes(&old.encode()[..40]).is_none());
    let other = MasterKey::generate(&mut OsRng).unwrap();
    assert!(open(&mut d.clone(), &other, old).is_err());
    for off in 0..3 {
        let i = pos(old.sequence, off).index as usize;
        for j in [0, 15, 511, 1024, BLOCK_BYTES - 1] {
            let mut corrupt = d.clone();
            corrupt.stable[i][j] ^= 1;
            assert!(open(&mut corrupt, &master, old).is_err());
            assert!(stage_next(&mut corrupt, &master, old, name("no"), b"").is_err());
            assert_eq!(corrupt.ops, 0);
        }
        let mut broken = d.clone();
        broken.read_error = Some(i as u64);
        assert!(matches!(
            open(&mut broken, &master, old),
            Err(Error::Io(()))
        ));
    }
    let original = d.clone();
    let mut advanced = d;
    let new = stage_next(&mut advanced, &master, old, name("next"), b"new").unwrap();
    assert!(open(&mut original.clone(), &master, new).is_err());
    // Rollback of both medium AND externally supplied anchor cannot be detected here.
    assert!(open(&mut original.clone(), &master, old).is_ok());
}

#[test]
fn explicit_empty_exact_extent_required_and_limits_fail_before_writes() {
    let master = MasterKey::generate(&mut OsRng).unwrap();
    for pos in 0..6 {
        let mut d = Disk::new();
        d.stable[pos][BLOCK_BYTES - 1] = 1;
        assert_eq!(
            stage_first(
                &mut d,
                &master,
                &mut OsRng,
                NonZeroU64::MIN,
                name("file"),
                b"x"
            ),
            Err(Error::InUse)
        );
        assert_eq!(d.ops, 0);
    }
    let mut d = Disk::new();
    d.stable.push([0; BLOCK_BYTES]);
    assert_eq!(
        stage_first(
            &mut d,
            &master,
            &mut OsRng,
            NonZeroU64::MIN,
            name("file"),
            b"x"
        ),
        Err(Error::Bounds)
    );
    assert_eq!(d.ops, 0);
    let (mut d, master, old) = base();
    assert_eq!(
        stage_next(&mut d, &master, old, name("file"), &[0; BLOCK_BYTES + 1]),
        Err(Error::Bounds)
    );
    let mut overflow = old;
    overflow.sequence = NonZeroU64::MAX;
    assert_eq!(
        stage_next(&mut d, &master, overflow, name("file"), b""),
        Err(Error::Bounds)
    );
    assert_eq!(d.ops, 0);
    for data in [&[][..], &[5; BLOCK_BYTES]] {
        let a = stage_next(&mut d, &master, old, name("renamed"), data).unwrap();
        let doc = open(&mut d, &master, a).unwrap();
        assert_eq!(doc.contents(), data);
        assert_eq!(doc.object, NonZeroU64::MIN);
    }
}

#[test]
fn flushed_temporary_file_reopens_readonly_with_recovered_master_and_detached_anchor() {
    use ruzt_seal::{Header, NormalKey, RecoveryKey, ScratchBlock, KDF_BLOCKS};
    use std::{
        fs,
        io::{Read, Seek, SeekFrom, Write},
    };
    struct FileDev(fs::File);
    impl Device for FileDev {
        type Error = std::io::Error;
        fn blocks(&self) -> u64 {
            self.0.metadata().unwrap().len() / BLOCK_BYTES as u64
        }
        fn read(&mut self, i: u64, out: &mut Block) -> Result<(), Self::Error> {
            self.0.seek(SeekFrom::Start(i * BLOCK_BYTES as u64))?;
            self.0.read_exact(out)
        }
        fn write(&mut self, i: u64, bytes: &Block) -> Result<(), Self::Error> {
            self.0.seek(SeekFrom::Start(i * BLOCK_BYTES as u64))?;
            self.0.write_all(bytes)
        }
        fn flush(&mut self) -> Result<(), Self::Error> {
            self.0.sync_all()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disposable");
    let mut file = FileDev(
        fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap(),
    );
    file.0.set_len(DEVICE_BLOCKS * BLOCK_BYTES as u64).unwrap();
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let id = master.volume_id();
    let mut platform = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(platform.as_mut()).unwrap();
    let mut mem = vec![ScratchBlock::new(); KDF_BLOCKS];
    let normal = NormalKey::derive(id, b"host fixture only", &platform, &mut mem).unwrap();
    let recovery = RecoveryKey::generate(&mut OsRng).unwrap();
    let header = Header::build(&master, &normal, &recovery).unwrap();
    let text = b"a private body that should not be on the raw image";
    let filename = "a private file name";
    let first = stage_first(
        &mut file,
        &master,
        &mut OsRng,
        NonZeroU64::MIN,
        name("earlier"),
        b"first",
    )
    .unwrap();
    let anchor = stage_next(&mut file, &master, first, name(filename), text)
        .unwrap()
        .encode();
    drop((master, normal, file, mem, platform));
    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(text.len()).any(|w| w == text));
    assert!(!raw
        .windows(filename.len())
        .any(|w| w == filename.as_bytes()));
    let restored = Header::from_bytes(header.as_bytes())
        .unwrap()
        .unlock_recovery(id, &recovery)
        .unwrap();
    let commitment = Commitment::from_trusted_bytes(&anchor).unwrap();
    let mut readonly = FileDev(fs::File::open(&path).unwrap());
    let doc = open(&mut readonly, &restored, commitment).unwrap();
    assert_eq!(doc.name.as_str(), filename);
    assert_eq!(doc.contents(), text);
    assert_eq!(fs::read(&path).unwrap(), raw);
}

#[test]
fn authenticated_but_malformed_writer_output_is_rejected_before_returning_data() {
    let (base, master, original) = base();
    let at = |i| pos(original.sequence, i);
    let idx = |i| at(i).index as usize;
    for fault in 0..9 {
        let mut d = base.clone();
        let mut anchor = original;
        let mut root = d.stable[idx(0)];
        master
            .open_metadata(Metadata::Checkpoint, at(0), &anchor.root, &mut root)
            .unwrap();
        let mut cat = d.stable[idx(1)];
        master
            .open_metadata(
                Metadata::Catalog,
                at(1),
                root[16..32].try_into().unwrap(),
                &mut cat,
            )
            .unwrap();
        match fault {
            0 => root[0] ^= 1,
            1 => root[BLOCK_BYTES - 1] = 1,
            2 => cat[8..16].fill(0),
            3 => cat[16..18].copy_from_slice(&u16::MAX.to_le_bytes()),
            4 => cat[NAME] = b'/',
            5 => cat[NAME] = 0xff,
            6 => cat[19] ^= 1, // correctly authenticated catalog, invalid file-key envelope
            7 => cat[BLOCK_BYTES - 1] = 1,
            8 => {
                let id =
                    NonZeroU64::new(u64::from_le_bytes(cat[8..16].try_into().unwrap())).unwrap();
                let file = master.open_file_key(id, &cat[19..DOC_TAG]).unwrap();
                let mut data = d.stable[idx(2)];
                file.open_chunk(at(2), cat[DOC_TAG..NAME].try_into().unwrap(), &mut data)
                    .unwrap();
                data[BLOCK_BYTES - 1] = 1; // correctly sealed, but tail extends beyond declared length
                cat[DOC_TAG..NAME].copy_from_slice(&file.seal_chunk(at(2), &mut data).unwrap());
                d.stable[idx(2)] = data;
            }
            _ => unreachable!(),
        }
        let updated = master
            .seal_metadata(Metadata::Catalog, at(1), &mut cat)
            .unwrap();
        d.stable[idx(1)] = cat;
        root[16..32].copy_from_slice(&updated);
        anchor.root = master
            .seal_metadata(Metadata::Checkpoint, at(0), &mut root)
            .unwrap();
        d.stable[idx(0)] = root;
        assert!(
            open(&mut d, &master, anchor).is_err(),
            "accepted malformed case {fault}"
        );
        assert_eq!(d.ops, 0);
    }
}
