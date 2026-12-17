//! Fenced, software-rendered VirtIO GPU 2D scanout (VirtIO 1.2 §5.7).
//! There is one in-flight command, one private resource and one DMA lease.
//! Clients cannot supply device addresses, descriptors or raw commands.
use crate::transport::{Dma, Error, Transport};
use core::sync::atomic::{fence, Ordering};

const QUEUE: u16 = 8;
const AVAIL: usize = 128;
const USED: usize = 256;
const REQUEST: usize = 512;
const RESPONSE: usize = 1024;
const BACKING: usize = 4096;
const HEADER: usize = 24;
const INFO: usize = HEADER + 16 * 24;
const RESOURCE: u32 = 1;
pub const DMA_BITS: u8 = 21;
pub const MAX_WIDTH: u32 = 800;
pub const MAX_HEIGHT: u32 = 600;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mode {
    pub scanout: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Mode {
    pub fn bounds(self) -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        }
    }
    fn accepts(self, r: Rect) -> bool {
        r.width != 0
            && r.height != 0
            && r.x
                .checked_add(r.width)
                .is_some_and(|end| end <= self.width)
            && r.y
                .checked_add(r.height)
                .is_some_and(|end| end <= self.height)
    }
}

#[derive(Clone, Copy)]
enum State {
    Idle,
    Pending {
        fence: u64,
        expected: u32,
        bytes: usize,
    },
    Failed,
}

/// Queue setup assumes the PCI adapter already reset the device before DMA
/// binding and selected control queue zero. Any transport error requires exit.
pub struct Gpu<T, D> {
    transport: T,
    dma: D,
    index: u16,
    next_fence: u64,
    state: State,
}

impl<T: Transport, D: Dma> Gpu<T, D> {
    pub fn new(mut t: T, mut d: D) -> Result<Self, Error> {
        if d.bytes() < (1 << DMA_BITS)
            || !d.iova().is_multiple_of(4096)
            || d.iova().checked_add(d.bytes() as u64).is_none()
        {
            return Err(Error::Bounds);
        }
        if t.read8(20)? != 0 {
            return Err(Error::Failed);
        }
        t.write8(20, 3)?;
        t.write32(0, 1)?;
        // Modern layout and platform DMA translation are mandatory.
        if t.read32(4)? & 3 != 3 {
            return Err(Error::Unsupported);
        }
        t.write32(8, 0)?;
        t.write32(12, 0)?;
        t.write32(8, 1)?;
        t.write32(12, 3)?;
        t.write8(20, 11)?;
        if t.read8(20)? != 11 {
            return Err(Error::Unsupported);
        }
        t.write16(22, 0)?;
        if t.read16(18)? < 2 || t.read16(24)? < QUEUE || t.read16(28)? != 0 {
            return Err(Error::Unsupported);
        }
        t.write16(16, u16::MAX)?;
        t.write16(24, QUEUE)?;
        t.write16(26, 0)?;
        if t.read16(26)? != 0 {
            return Err(Error::Unsupported);
        }
        // The kernel zeroes the fresh backing. Initialize the queue explicitly,
        // independent of firmware or device-owned ring state.
        for at in (0..BACKING).step_by(64) {
            d.write(at, &[0; 64])?;
        }
        for (reg, at) in [(32, 0), (40, AVAIL), (48, USED)] {
            let addr = d.iova() + at as u64;
            t.write32(reg, addr as u32)?;
            t.write32(reg + 4, (addr >> 32) as u32)?;
        }
        fence(Ordering::SeqCst);
        t.write16(28, 1)?;
        t.write8(20, 15)?;
        if t.read8(20)? != 15 {
            return Err(Error::Failed);
        }
        Ok(Self {
            transport: t,
            dma: d,
            index: 0,
            next_fence: 1,
            state: State::Idle,
        })
    }

    fn command(
        &mut self,
        opcode: u32,
        words: &[u32],
        expected: u32,
        bytes: usize,
    ) -> Result<(), Error> {
        if !matches!(self.state, State::Idle) {
            return Err(Error::Busy);
        }
        self.state = State::Failed;
        if self.transport.read8(20)? != 15 {
            return Err(Error::Failed);
        }
        let id = self.next_fence;
        self.next_fence = id.checked_add(1).ok_or(Error::Failed)?;
        let mut header = [0u8; HEADER];
        header[..4].copy_from_slice(&opcode.to_le_bytes());
        header[4..8].copy_from_slice(&1u32.to_le_bytes());
        header[8..16].copy_from_slice(&id.to_le_bytes());
        self.dma.write(REQUEST, &header)?;
        for (i, w) in words.iter().enumerate() {
            self.dma.write(REQUEST + HEADER + i * 4, &w.to_le_bytes())?;
        }
        self.dma.write(RESPONSE, &[0; HEADER])?;
        for (offset, addr, len, flags, next) in [
            (0, REQUEST, HEADER + words.len() * 4, 1u16, 1u16),
            (16, RESPONSE, bytes, 2, 0),
        ] {
            self.dma
                .write(offset, &(self.dma.iova() + addr as u64).to_le_bytes())?;
            self.dma.write(offset + 8, &(len as u32).to_le_bytes())?;
            self.dma.write(offset + 12, &flags.to_le_bytes())?;
            self.dma.write(offset + 14, &next.to_le_bytes())?;
        }
        self.dma.write(
            AVAIL + 4 + usize::from(self.index % QUEUE) * 2,
            &0u16.to_le_bytes(),
        )?;
        fence(Ordering::SeqCst);
        self.dma
            .write_index(AVAIL + 2, self.index.wrapping_add(1))?;
        fence(Ordering::SeqCst);
        self.transport.notify()?;
        self.state = State::Pending {
            fence: id,
            expected,
            bytes,
        };
        Ok(())
    }

    /// Completion is validated including the one descriptor head, the exact
    /// used length, and the fence ID. Malformed device output poisons the queue.
    fn complete(&mut self, mut wait: impl FnMut() -> Result<(), Error>) -> Result<(), Error> {
        let State::Pending {
            fence: id,
            expected,
            bytes,
        } = self.state
        else {
            return Err(Error::Failed);
        };
        self.state = State::Failed;
        let used = loop {
            let n = self.dma.read_index(USED + 2)?;
            if n != self.index {
                break n;
            }
            wait()?;
        };
        fence(Ordering::SeqCst);
        if used != self.index.wrapping_add(1) {
            return Err(Error::Device);
        }
        let mut entry = [0; 8];
        self.dma
            .read(USED + 4 + usize::from(self.index % QUEUE) * 8, &mut entry)?;
        let mut hdr = [0; HEADER];
        self.dma.read(RESPONSE, &mut hdr)?;
        if le(&entry, 0) != 0
            || le(&entry, 4) as usize != bytes
            || le(&hdr, 0) != expected
            || le(&hdr, 4) != 1
            || u64::from_le_bytes(hdr[8..16].try_into().unwrap()) != id
        {
            return Err(Error::Device);
        }
        self.index = used;
        self.state = State::Idle;
        Ok(())
    }

    fn exec(
        &mut self,
        opcode: u32,
        words: &[u32],
        wait: &mut impl FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.command(opcode, words, 0x1100, HEADER)?;
        self.complete(wait)
    }

    /// Select the first enabled scanout, with a resource capped to the fixed
    /// budget rather than trusting arbitrary dimensions supplied by a device.
    pub fn activate(
        mut self,
        mut wait: impl FnMut() -> Result<(), Error>,
    ) -> Result<Scanout<T, D>, Error> {
        self.command(0x100, &[], 0x1101, INFO)?;
        self.complete(&mut wait)?;
        let mut info = [0; INFO - HEADER];
        self.dma.read(RESPONSE + HEADER, &mut info)?;
        let mode = select_mode(&info)?;
        let addr = self.dma.iova() + BACKING as u64;
        self.exec(0x101, &[RESOURCE, 2, mode.width, mode.height], &mut wait)?;
        self.exec(
            0x106,
            &[
                RESOURCE,
                1,
                addr as u32,
                (addr >> 32) as u32,
                mode.width * mode.height * 4,
                0,
            ],
            &mut wait,
        )?;
        self.exec(
            0x103,
            &[0, 0, mode.width, mode.height, mode.scanout, RESOURCE],
            &mut wait,
        )?;
        Ok(Scanout { gpu: self, mode })
    }
}

fn select_mode(info: &[u8]) -> Result<Mode, Error> {
    info.chunks_exact(24)
        .take(16)
        .enumerate()
        .find_map(|(n, p)| {
            let width = le(p, 8).min(MAX_WIDTH);
            let height = le(p, 12).min(MAX_HEIGHT);
            (le(p, 16) != 0 && width != 0 && height != 0).then_some(Mode {
                scanout: n as u32,
                width,
                height,
            })
        })
        .ok_or(Error::Unsupported)
}

fn le(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(d[i..i + 4].try_into().unwrap())
}

pub struct Scanout<T, D> {
    gpu: Gpu<T, D>,
    mode: Mode,
}
impl<T: Transport, D: Dma> Scanout<T, D> {
    pub fn mode(&self) -> Mode {
        self.mode
    }
    /// Copy a tight client rectangle only while the previous fenced transfer
    /// has completed. Clients never map the device-visible backing itself.
    pub fn stage(&mut self, r: Rect, bgrx: &[u8]) -> Result<(), Error> {
        if !matches!(self.gpu.state, State::Idle) {
            return Err(Error::Failed);
        }
        if !self.mode.accepts(r) || bgrx.len() != (r.width * r.height * 4) as usize {
            return Err(Error::Bounds);
        }
        for (y, row) in bgrx.chunks_exact((r.width * 4) as usize).enumerate() {
            let offset = ((r.y as usize + y) * self.mode.width as usize + r.x as usize) * 4;
            self.gpu.dma.write(BACKING + offset, row)?;
        }
        Ok(())
    }

    pub fn present(
        &mut self,
        r: Rect,
        mut wait: impl FnMut() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !self.mode.accepts(r) {
            return Err(Error::Bounds);
        }
        let off = u64::from(r.y * self.mode.width + r.x) * 4;
        self.gpu.exec(
            0x105,
            &[
                r.x,
                r.y,
                r.width,
                r.height,
                off as u32,
                (off >> 32) as u32,
                RESOURCE,
                0,
            ],
            &mut wait,
        )?;
        self.gpu.exec(
            0x104,
            &[r.x, r.y, r.width, r.height, RESOURCE, 0],
            &mut wait,
        )
    }
}

#[cfg(test)]
mod tests;
