//! Modern VirtIO input event queue (VirtIO 1.2 §5.8). Every descriptor
//! exposes exactly one eight-byte writable event; no device-supplied address
//! or length is ever used as a CPU pointer. Status/LED output is not used.
use crate::transport::{Dma, Error, Transport};
use core::sync::atomic::{fence, Ordering};
use ruzt_abi::input::{Event, KeyState, Source};

pub const SIZE: usize = 32;
const AVAIL: usize = SIZE * 16;
const USED: usize = 640;
const DATA: usize = 1024;
const REQUIRED_HIGH: u32 = 3; // VERSION_1 and ACCESS_PLATFORM
/// Identify supported single-function devices by capabilities, never names,
/// PCI order or a specific keyboard layout. Combined seats and absolute
/// pointer devices need a richer protocol and are intentionally not treated
/// as a second supported relative device.
pub fn classify(keys: &[u8], relative: &[u8]) -> Option<Source> {
    let keyboard = keys.iter().take(32).enumerate().any(|(i, b)| {
        // Code zero is reserved, and mouse buttons start above this range.
        (if i == 0 { *b & !1 } else { *b }) != 0
    });
    let pointer = relative.first().is_some_and(|b| b & 3 == 3);
    match (keyboard, pointer) {
        (true, false) => Some(Source::Keyboard),
        (false, true) => Some(Source::Pointer),
        _ => None,
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Raw {
    pub kind: u16,
    pub code: u16,
    pub value: i32,
}

pub struct Queue<T, D> {
    io: T,
    dma: D,
    last: u16,
    published: u16,
    failed: bool,
}
impl<T: Transport, D: Dma> Queue<T, D> {
    pub fn new(mut io: T, mut dma: D) -> Result<Self, Error> {
        if dma.bytes() < 4096
            || !dma.iova().is_multiple_of(4096)
            || dma.iova().checked_add(4096).is_none()
        {
            return Err(Error::Bounds);
        }
        io.write8(20, 0)?;
        let mut reset = false;
        for _ in 0..1000 {
            if io.read8(20)? == 0 {
                reset = true;
                break;
            }
            core::hint::spin_loop()
        }
        if !reset {
            return Err(Error::Failed);
        }
        io.write8(20, 1)?;
        io.write8(20, 3)?;
        io.write32(0, 1)?;
        if io.read32(4)? & REQUIRED_HIGH != REQUIRED_HIGH {
            return Err(Error::Unsupported);
        }
        for (page, features) in [(0, 0), (1, REQUIRED_HIGH)] {
            io.write32(8, page)?;
            io.write32(12, features)?;
        }
        io.write8(20, 11)?;
        if io.read8(20)? != 11 {
            return Err(Error::Unsupported);
        }
        io.write16(22, 0)?;
        if io.read16(18)? < 2 || io.read16(24)? < SIZE as u16 || io.read16(28)? != 0 {
            return Err(Error::Unsupported);
        }
        io.write16(16, u16::MAX)?;
        io.write16(24, SIZE as u16)?;
        io.write16(26, 0)?;
        if io.read16(26)? != 0 {
            return Err(Error::Unsupported);
        }
        for off in (0..4096).step_by(64) {
            dma.write(off, &[0; 64])?
        }
        for i in 0..SIZE {
            dma.write(i * 16, &(dma.iova() + (DATA + 8 * i) as u64).to_le_bytes())?;
            dma.write(i * 16 + 8, &8u32.to_le_bytes())?;
            dma.write(i * 16 + 12, &2u16.to_le_bytes())?;
            dma.write(AVAIL + 4 + i * 2, &(i as u16).to_le_bytes())?;
        }
        for (reg, off) in [(32, 0), (40, AVAIL), (48, USED)] {
            let addr = dma.iova() + off as u64;
            io.write32(reg, addr as u32)?;
            io.write32(reg + 4, (addr >> 32) as u32)?;
        }
        fence(Ordering::SeqCst);
        dma.write_index(AVAIL + 2, SIZE as u16)?;
        fence(Ordering::SeqCst);
        io.write16(28, 1)?;
        io.write8(20, 15)?;
        if io.read8(20)? != 15 {
            return Err(Error::Failed);
        }
        io.notify()?;
        Ok(Self {
            io,
            dma,
            last: 0,
            published: SIZE as u16,
            failed: false,
        })
    }
    /// Drain a single completion snapshot. Recycle nothing until all IDs,
    /// lengths and returned event slots in that snapshot have been validated.
    pub fn drain(&mut self, out: &mut [Raw; SIZE]) -> Result<usize, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        self.failed = true;
        if self.io.read8(20)? != 15 {
            return Err(Error::Device);
        }
        let end = self.dma.read_index(USED + 2)?;
        let count = usize::from(end.wrapping_sub(self.last));
        if count > SIZE {
            return Err(Error::Device);
        }
        if count > 0 {
            fence(Ordering::SeqCst);
            let mut seen = 0u32;
            for (i, event) in out.iter_mut().enumerate().take(count) {
                let used = usize::from(self.last.wrapping_add(i as u16)) % SIZE;
                let mut entry = [0u8; 8];
                self.dma.read(USED + 4 + 8 * used, &mut entry)?;
                let id = u32::from_le_bytes(entry[..4].try_into().unwrap());
                if id >= SIZE as u32 || entry[4..] != 8u32.to_le_bytes() || seen & (1u32 << id) != 0
                {
                    return Err(Error::Device);
                }
                seen |= 1u32 << id;
                let mut raw = [0; 8];
                self.dma.read(DATA + 8 * id as usize, &mut raw)?;
                *event = Raw {
                    kind: u16::from_le_bytes(raw[0..2].try_into().unwrap()),
                    code: u16::from_le_bytes(raw[2..4].try_into().unwrap()),
                    value: i32::from_le_bytes(raw[4..8].try_into().unwrap()),
                };
                let next = usize::from(self.published.wrapping_add(i as u16)) % SIZE;
                self.dma
                    .write(AVAIL + 4 + next * 2, &(id as u16).to_le_bytes())?;
            }
            self.last = end;
            self.published = self.published.wrapping_add(count as u16);
            fence(Ordering::SeqCst);
            self.dma.write_index(AVAIL + 2, self.published)?;
            fence(Ordering::SeqCst);
            self.io.notify()?;
        }
        self.failed = false;
        Ok(count)
    }
}

/// Buffer one bounded Linux input report. A truncated report, overflow or a
/// SYN_DROPPED discards the *entire* report, never half a key transition.
pub struct Reports {
    source: Source,
    pending: [Event; SIZE],
    n: usize,
    lost: bool,
    dx: i32,
    dy: i32,
}
impl Reports {
    pub fn new(source: Source) -> Self {
        Self {
            source,
            pending: [Event::Reset; SIZE],
            n: 0,
            lost: false,
            dx: 0,
            dy: 0,
        }
    }
    fn push(&mut self, e: Event) {
        if self.n == SIZE {
            self.lost = true;
        } else {
            self.pending[self.n] = e;
            self.n += 1;
        }
    }
    fn motion(&mut self) {
        if self.dx != 0 || self.dy != 0 {
            self.push(Event::Motion {
                dx: self.dx,
                dy: self.dy,
            });
            self.dx = 0;
            self.dy = 0;
        }
    }
    pub fn accept(&mut self, r: Raw, mut emit: impl FnMut(Event)) {
        if r.kind == 0 && r.code == 0 {
            self.motion();
            if self.lost {
                emit(Event::Reset)
            } else {
                for x in &self.pending[..self.n] {
                    emit(*x)
                }
            }
            self.n = 0;
            self.lost = false;
            return;
        }
        if r.kind == 0 && r.code == 3 {
            self.lost = true;
            return;
        }
        if self.lost {
            return;
        }
        match (self.source, r.kind, r.code, r.value) {
            (Source::Keyboard, 1, code @ 1..=255, value @ 0..=2) => self.push(Event::Key {
                code,
                state: [KeyState::Released, KeyState::Pressed, KeyState::Repeat][value as usize],
            }),
            (Source::Pointer, 2, 0, dx) => self.dx = self.dx.saturating_add(dx),
            (Source::Pointer, 2, 1, dy) => self.dy = self.dy.saturating_add(dy),
            (Source::Pointer, 1, code @ 0x110..=0x11f, value @ 0..=1) => {
                self.motion();
                self.push(Event::Button {
                    code,
                    pressed: value != 0,
                });
            }
            (Source::Pointer, 2, 8, steps) if steps != 0 => {
                self.motion();
                self.push(Event::Wheel { steps });
            }
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests;
