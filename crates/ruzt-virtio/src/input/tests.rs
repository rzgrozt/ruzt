use super::*;

struct Registers {
    common: [u8; 56],
    features: u64,
    select: u32,
    capacity: u64,
    reject: bool,
    notification_fails: bool,
}

impl Registers {
    fn new(features: u64) -> Self {
        let mut common = [0; 56];
        common[18..20].copy_from_slice(&2u16.to_le_bytes());
        common[24..26].copy_from_slice(&(SIZE as u16).to_le_bytes());
        Self {
            common,
            features,
            select: 0,
            capacity: 128,
            reject: false,
            notification_fails: false,
        }
    }
}

impl Transport for Registers {
    fn read8(&self, at: u64) -> Result<u8, Error> {
        Ok(self.common[at as usize])
    }
    fn read16(&self, at: u64) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(
            self.common[at as usize..at as usize + 2]
                .try_into()
                .unwrap(),
        ))
    }
    fn read32(&self, at: u64) -> Result<u32, Error> {
        if at == 4 {
            return Ok((self.features >> (self.select * 32)) as u32);
        }
        Ok(u32::from_le_bytes(
            self.common[at as usize..at as usize + 4]
                .try_into()
                .unwrap(),
        ))
    }
    fn write8(&mut self, at: u64, value: u8) -> Result<(), Error> {
        self.common[at as usize] = if at == 20 && value == 11 && self.reject {
            3
        } else {
            value
        };
        Ok(())
    }
    fn write16(&mut self, at: u64, value: u16) -> Result<(), Error> {
        self.common[at as usize..at as usize + 2].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
    fn write32(&mut self, at: u64, value: u32) -> Result<(), Error> {
        if at == 0 {
            self.select = value;
        }
        self.common[at as usize..at as usize + 4].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }
    fn device32(&self, at: u64) -> Result<u32, Error> {
        Ok((self.capacity >> (at * 8)) as u32)
    }
    fn notify(&mut self) -> Result<(), Error> {
        if self.notification_fails {
            Err(Error::Transport)
        } else {
            Ok(())
        }
    }
}

struct Memory([u8; 4096]);
impl Dma for Memory {
    fn bytes(&self) -> usize {
        self.0.len()
    }
    fn iova(&self) -> u64 {
        0x0200_0000
    }
    fn read(&self, at: usize, output: &mut [u8]) -> Result<(), Error> {
        output.copy_from_slice(self.0.get(at..at + output.len()).ok_or(Error::Bounds)?);
        Ok(())
    }
    fn write(&mut self, at: usize, input: &[u8]) -> Result<(), Error> {
        self.0
            .get_mut(at..at + input.len())
            .ok_or(Error::Bounds)?
            .copy_from_slice(input);
        Ok(())
    }
    fn read_index(&self, at: usize) -> Result<u16, Error> {
        let mut bytes = [0; 2];
        self.read(at, &mut bytes)?;
        Ok(u16::from_le_bytes(bytes))
    }
    fn write_index(&mut self, at: usize, value: u16) -> Result<(), Error> {
        self.write(at, &value.to_le_bytes())
    }
}

fn queue() -> Queue<Registers, Memory> {
    Queue::new(Registers::new(3u64 << 32), Memory([0; 4096])).unwrap()
}
fn complete(q: &mut Queue<Registers, Memory>, offset: u16, id: u32, len: u32) {
    let p = USED + 4 + (offset as usize % SIZE) * 8;
    q.dma.write(p, &id.to_le_bytes()).unwrap();
    q.dma.write(p + 4, &len.to_le_bytes()).unwrap();
}
#[test]
fn validates_batch_before_publishing_and_poison_on_error() {
    for (bad_id, bad_len, count) in [(32, 8, 2), (0, 8, 2), (1, 7, 2), (1, 8, 33)] {
        let mut q = queue();
        complete(&mut q, 0, 0, 8);
        complete(&mut q, 1, bad_id, bad_len);
        q.dma.write_index(USED + 2, count).unwrap();
        let mut buf = [Raw::default(); SIZE];
        assert_eq!(q.drain(&mut buf), Err(Error::Device));
        assert_eq!(q.dma.read_index(AVAIL + 2), Ok(SIZE as u16));
        assert_eq!(q.drain(&mut buf), Err(Error::Failed));
    }
}
#[test]
fn recycles_out_of_order_and_across_index_wrap() {
    let mut q = queue();
    q.last = u16::MAX;
    q.published = q.last.wrapping_add(SIZE as u16);
    complete(&mut q, u16::MAX, 9, 8);
    complete(&mut q, 0, 2, 8);
    q.dma
        .write(DATA + 9 * 8, &[2, 0, 1, 0, 0xfe, 0xff, 0xff, 0xff])
        .unwrap();
    q.dma.write_index(USED + 2, 1).unwrap();
    let mut buf = [Raw::default(); SIZE];
    assert_eq!(q.drain(&mut buf), Ok(2));
    assert_eq!(
        buf[0],
        Raw {
            kind: 2,
            code: 1,
            value: -2
        }
    );
    assert_eq!(q.dma.read_index(AVAIL + 2), Ok(33));
    assert_eq!(q.drain(&mut buf), Ok(0));
    assert!(matches!(
        Queue::new(Registers::new(1u64 << 32), Memory([0; 4096])),
        Err(Error::Unsupported)
    ));
}
#[test]
fn reports_preserve_motion_before_buttons_and_drop_partial_state() {
    let mut s = Reports::new(Source::Pointer);
    let mut received = [Event::Reset; 4];
    let mut i = 0;
    for (kind, code, value) in [
        (2, 0, 7),
        (2, 1, -9),
        (1, 0x110, 1),
        (1, 30, 1),
        (2, 0, 2),
        (0, 0, 0),
        (2, 0, 2),
        (0, 3, 0),
        (2, 1, 8),
        (0, 0, 0),
    ] {
        s.accept(Raw { kind, code, value }, |e| {
            received[i] = e;
            i += 1;
        });
    }
    assert_eq!(
        received,
        [
            Event::Motion { dx: 7, dy: -9 },
            Event::Button {
                code: 0x110,
                pressed: true
            },
            Event::Motion { dx: 2, dy: 0 },
            Event::Reset
        ]
    );
    assert_eq!(i, 4);
    let mut k = Reports::new(Source::Keyboard);
    for _ in 0..=SIZE {
        k.accept(
            Raw {
                kind: 1,
                code: 30,
                value: 1,
            },
            |_| panic!("partial report"),
        )
    }
    let mut out = None;
    k.accept(Raw::default(), |e| {
        assert!(out.is_none());
        out = Some(e)
    });
    assert_eq!(out, Some(Event::Reset));
}

#[test]
fn classifies_capabilities_without_keymap_and_rejects_unsupported_roles() {
    let mut keys = [0; 128];
    keys[0] = 1;
    assert_eq!(classify(&keys, &[]), None); // Reserved key zero.
    keys[0x110 / 8] = 1;
    assert_eq!(classify(&keys, &[3]), Some(Source::Pointer));
    assert_eq!(classify(&keys, &[1]), None); // Missing Y.
    keys[2] = 0x80;
    assert_eq!(classify(&keys, &[]), Some(Source::Keyboard));
    assert_eq!(classify(&keys, &[3]), None); // Cannot lose half a combined seat.
}
