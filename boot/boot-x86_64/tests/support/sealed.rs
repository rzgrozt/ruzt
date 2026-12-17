use rand_core::{OsRng, TryRngCore};
use ruzt_seal::{
    Header, MasterKey, NormalKey, RecoveryKey, ScratchBlock, HEADER_BYTES, KDF_BLOCKS,
};
use ruzt_volume::{
    sealed::{
        fixture::{DiskAnchor, TreeDevice},
        Volume,
    },
    Block, Device, BLOCK_BYTES,
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub const PHYSICAL_BLOCKS: u64 = (16 * 1024 * 1024 / BLOCK_BYTES) as u64;

struct Image(File);
impl Device for Image {
    type Error = io::Error;
    fn blocks(&self) -> u64 {
        PHYSICAL_BLOCKS
    }
    fn read(&mut self, index: u64, data: &mut Block) -> io::Result<()> {
        assert!(index < self.blocks());
        self.0.seek(SeekFrom::Start(index * BLOCK_BYTES as u64))?;
        self.0.read_exact(data)
    }
    fn write(&mut self, index: u64, data: &Block) -> io::Result<()> {
        assert!(index < self.blocks());
        self.0.seek(SeekFrom::Start(index * BLOCK_BYTES as u64))?;
        self.0.write_all(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}

/// Only fixtures may copy exported recovery bytes into a bootstrap binary.
/// All generated values belong exclusively to a new disposable test file.
pub fn provision(path: &Path) -> [u8; 112] {
    let master = MasterKey::generate(&mut OsRng).expect("host test entropy");
    let recovery = RecoveryKey::generate(&mut OsRng).expect("host test recovery entropy");
    let mut platform = [0; 32];
    OsRng.try_fill_bytes(&mut platform).unwrap();
    let mut out = [0; 112];
    out[..16].copy_from_slice(&master.volume_id());
    out[16..80].copy_from_slice(recovery.backup_bytes());
    out[80..112].copy_from_slice(&platform);
    let normal = NormalKey::derive(
        master.volume_id(),
        b"QEMU-only sealed storage passphrase",
        &platform,
        &mut vec![ScratchBlock::default(); KDF_BLOCKS],
    )
    .expect("normal fixture slot");
    let header = Header::build(&master, &normal, &recovery).expect("both authenticated slots");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    file.set_len(PHYSICAL_BLOCKS * BLOCK_BYTES as u64).unwrap();
    let mut data = [0; BLOCK_BYTES];
    data[..HEADER_BYTES].copy_from_slice(header.as_bytes());
    let mut raw = Image(file.try_clone().unwrap());
    raw.write(PHYSICAL_BLOCKS - 2, &data).unwrap();
    raw.flush().unwrap();
    let anchor = DiskAnchor::new(raw).unwrap();
    let _v =
        Volume::format(TreeDevice(Image(file)), anchor, master).expect("new sealed fixture volume");
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify(image: &Path, material: &[u8; 112]) {
    let file = File::open(image).unwrap();
    let mut device = Image(file.try_clone().unwrap());
    let mut header = [0; BLOCK_BYTES];
    device.read(PHYSICAL_BLOCKS - 2, &mut header).unwrap();
    let master = Header::from_bytes(&header[..HEADER_BYTES])
        .unwrap()
        .unlock_recovery(
            material[..16].try_into().unwrap(),
            &RecoveryKey::from_backup(
                material[16..80]
                    .try_into()
                    .map(zeroize::Zeroizing::new)
                    .unwrap(),
            ),
        )
        .unwrap();
    let mut v = Volume::mount(
        TreeDevice(Image(file)),
        DiskAnchor::new(device).unwrap(),
        master,
    )
    .unwrap();
    let store = v.store().unwrap();
    let project = store.lookup(store.root(), "Private project").unwrap();
    for (name, id, expected) in [
        (
            "private-memo.md",
            3,
            [&[0x59u8; 4096][..], b"keep"].concat(),
        ),
        ("second-note.txt", 4, b"private note #2".to_vec()),
    ] {
        let file = store.lookup(project, name).unwrap();
        let info = store.info(file).unwrap();
        assert_eq!(
            (info.id.0, info.version, info.bytes),
            (id, 2, expected.len() as u64)
        );
        let mut data = vec![0; expected.len()];
        assert_eq!(store.read(file, 0, &mut data), Ok((data.len(), 2)));
        assert_eq!(data, expected);
    }
    let snap = v.snapshots().unwrap().next().unwrap();
    let old = v.read_snapshot(snap).unwrap();
    let project = old.lookup(old.root(), "Private project").unwrap();
    let memo = old.lookup(project, "private-memo.md").unwrap();
    assert_eq!(
        (
            old.info(memo).unwrap().version,
            old.info(memo).unwrap().bytes
        ),
        (1, 0)
    );
    let raw = std::fs::read(image).unwrap();
    for secret in [
        b"Private project".as_slice(),
        b"private-memo.md",
        b"private note #2",
        &[0x59; 32],
    ] {
        assert!(!raw
            .windows(secret.len())
            .any(|candidate| candidate == secret));
    }
}
