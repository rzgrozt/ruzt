//! Explicit creation and read-only inspection of unencrypted RuztFS v0 images.
#![forbid(unsafe_code)]

use ruzt_volume::{Block, Device, Volume, BLOCK_BYTES, MIN_BLOCKS};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub struct Image {
    file: File,
    blocks: u64,
}

impl Image {
    fn seek(&mut self, index: u64) -> io::Result<()> {
        if index >= self.blocks {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.file
            .seek(SeekFrom::Start(index * BLOCK_BYTES as u64))?;
        Ok(())
    }
}

impl Device for Image {
    type Error = io::Error;
    fn blocks(&self) -> u64 {
        self.blocks
    }
    fn read(&mut self, index: u64, block: &mut Block) -> io::Result<()> {
        self.seek(index)?;
        self.file.read_exact(block)
    }
    fn write(&mut self, index: u64, block: &Block) -> io::Result<()> {
        self.seek(index)?;
        self.file.write_all(block)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.sync_all()
    }
}

pub fn create(path: &Path, mib: u64) -> io::Result<()> {
    let size = mib
        .checked_mul(1024 * 1024)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let blocks = size / BLOCK_BYTES as u64;
    if blocks < MIN_BLOCKS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "image must be at least 2 MiB",
        ));
    }
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    file.set_len(size)?;
    Volume::format(Image { file, blocks })
        .map_err(|error| io::Error::other(format!("format failed: {error:?}")))?;
    Ok(())
}

pub fn open_read_only(path: &Path) -> io::Result<Volume<Image>> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() % BLOCK_BYTES as u64 != 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Volume::mount(Image {
        file,
        blocks: meta.len() / BLOCK_BYTES as u64,
    })
    .map_err(|error| io::Error::other(format!("mount failed: {error:?}")))
}
