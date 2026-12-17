extern crate std;
use super::*;
use std::{cell::RefCell, rc::Rc, vec, vec::Vec};

#[derive(Clone)]
struct Memory(Rc<RefCell<Vec<u8>>>);
impl Dma for Memory {
    fn bytes(&self) -> usize {
        self.0.borrow().len()
    }
    fn iova(&self) -> u64 {
        0x2000000
    }
    fn read(&self, o: usize, b: &mut [u8]) -> Result<(), Error> {
        b.copy_from_slice(&self.0.borrow()[o..o + b.len()]);
        Ok(())
    }
    fn write(&mut self, o: usize, b: &[u8]) -> Result<(), Error> {
        self.0.borrow_mut()[o..o + b.len()].copy_from_slice(b);
        Ok(())
    }
    fn read_index(&self, o: usize) -> Result<u16, Error> {
        let mut b = [0; 2];
        self.read(o, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    fn write_index(&mut self, o: usize, v: u16) -> Result<(), Error> {
        self.write(o, &v.to_le_bytes())
    }
}
struct Registers {
    regs: [u8; 56],
    mem: Memory,
    feature: u32,
    mode: u8,
}
impl Transport for Registers {
    fn read8(&self, o: u64) -> Result<u8, Error> {
        Ok(self.regs[o as usize])
    }
    fn read16(&self, o: u64) -> Result<u16, Error> {
        let n = o as usize;
        Ok(u16::from_le_bytes(self.regs[n..n + 2].try_into().unwrap()))
    }
    fn read32(&self, _: u64) -> Result<u32, Error> {
        Ok(self.feature)
    }
    fn write8(&mut self, o: u64, v: u8) -> Result<(), Error> {
        self.regs[o as usize] = v;
        Ok(())
    }
    fn write16(&mut self, o: u64, v: u16) -> Result<(), Error> {
        let n = o as usize;
        self.regs[n..n + 2].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }
    fn write32(&mut self, _: u64, _: u32) -> Result<(), Error> {
        Ok(())
    }
    fn device32(&self, _: u64) -> Result<u32, Error> {
        Ok(0)
    }
    fn notify(&mut self) -> Result<(), Error> {
        let n = self.mem.read_index(USED + 2)?;
        if self.mode == 5 {
            return Ok(());
        }
        let mut b = self.mem.0.borrow_mut();
        let op = le(&b, REQUEST);
        let sz = if op == 0x100 { INFO } else { HEADER };
        let code: u32 = if op == 0x100 { 0x1101 } else { 0x1100 };
        // Verify both descriptors address private request/response spans.
        assert_eq!(
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            self.mem.iova() + REQUEST as u64
        );
        assert_eq!(
            u64::from_le_bytes(b[16..24].try_into().unwrap()),
            self.mem.iova() + RESPONSE as u64
        );
        assert_eq!(le(&b, 24), sz as u32);
        if op == 0x100 {
            let p = RESPONSE + HEADER + 24;
            b[p + 8..p + 12].copy_from_slice(&1000u32.to_le_bytes());
            b[p + 12..p + 16].copy_from_slice(&500u32.to_le_bytes());
            b[p + 16..p + 20].copy_from_slice(&1u32.to_le_bytes());
        }
        b[RESPONSE..RESPONSE + 4].copy_from_slice(&code.to_le_bytes());
        b.copy_within(REQUEST + 4..REQUEST + 16, RESPONSE + 4);
        if self.mode == 1 {
            b[RESPONSE + 8] ^= 1;
        }
        let elem = USED + 4 + usize::from(n % QUEUE) * 8;
        b[elem..elem + 4].copy_from_slice(&u32::from(self.mode == 2).to_le_bytes());
        b[elem + 4..elem + 8]
            .copy_from_slice(&(sz as u32 - u32::from(self.mode == 3)).to_le_bytes());
        drop(b);
        self.mem
            .write_index(USED + 2, n.wrapping_add(if self.mode == 4 { 2 } else { 1 }))?;
        Ok(())
    }
}
fn parts(features: u32, mode: u8) -> (Registers, Memory) {
    let mem = Memory(Rc::new(RefCell::new(vec![0; 1 << DMA_BITS])));
    let mut r = Registers {
        regs: [0; 56],
        mem: mem.clone(),
        feature: features,
        mode,
    };
    r.write16(18, 2).unwrap();
    r.write16(24, 64).unwrap();
    (r, mem)
}
#[test]
fn only_modern_translated_devices_with_a_control_queue_are_accepted() {
    for features in 0..3 {
        let (t, d) = parts(features, 0);
        assert!(matches!(Gpu::new(t, d), Err(Error::Unsupported)));
    }
    let (mut t, d) = parts(3, 0);
    t.write16(24, 1).unwrap();
    assert!(matches!(Gpu::new(t, d), Err(Error::Unsupported)));
}
#[test]
fn fenced_commands_wrap_and_rows_obey_scanout_bounds() {
    let (t, d) = parts(3, 0);
    let copy = d.clone();
    let mut s = Gpu::new(t, d).unwrap().activate(|| panic!()).unwrap();
    assert_eq!(
        s.mode(),
        Mode {
            scanout: 1,
            width: 800,
            height: 500
        }
    );
    let rect = Rect {
        x: 798,
        y: 498,
        width: 2,
        height: 2,
    };
    let pixels = [1; 16];
    s.stage(rect, &pixels).unwrap();
    assert_eq!(
        copy.0.borrow()[BACKING + (498 * 800 + 798) * 4..BACKING + 499 * 800 * 4],
        [1; 8]
    );
    assert_eq!(copy.0.borrow()[BACKING + 499 * 800 * 4], 0);
    for i in [0, 1, 2, u16::MAX] {
        s.gpu.index = i;
        let mut m = copy.clone();
        m.write_index(USED + 2, i).unwrap();
        s.present(rect, || panic!()).unwrap();
    }
    assert_eq!(
        s.stage(
            Rect {
                x: u32::MAX,
                ..rect
            },
            &pixels
        ),
        Err(Error::Bounds)
    );
    assert_eq!(s.stage(Rect { height: 0, ..rect }, &[]), Err(Error::Bounds));
    assert_eq!(s.stage(rect, &pixels[..8]), Err(Error::Bounds));
    assert_eq!(
        s.present(Rect { x: 799, ..rect }, || panic!()),
        Err(Error::Bounds)
    );
}
#[test]
fn incorrect_fence_identity_used_lengths_and_timeout_do_not_publish_a_scanout() {
    for mode in 1..=5 {
        let (t, d) = parts(3, mode);
        let result = Gpu::new(t, d).unwrap().activate(|| Err(Error::Failed));
        assert!(matches!(result, Err(Error::Device) | Err(Error::Failed)));
    }
}
