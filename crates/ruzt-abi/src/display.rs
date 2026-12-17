//! Single-compositor display protocol. A read-only staging page, not a device
//! DMA mapping, carries tightly packed four-byte BGRX pixels.
use super::{IpcMessage, FRAME_BYTES};

/// Driver's receive endpoint slot at startup.
pub const REQUEST: u64 = 0;
/// Driver's send-only reply endpoint slot.
pub const REPLY: u64 = 1;
/// Exclusive VirtIO GPU PCI lease slot.
pub const DEVICE: u64 = 2;
/// Private process and DMA budget slot.
pub const MEMORY: u64 = 3;
/// Query current scanout dimensions.
pub const GEOMETRY: u64 = 1;
/// Transfer one read-only staging frame to the driver.
pub const ATTACH: u64 = 2;
/// Copy one bounded rectangle from the staging frame.
pub const WRITE: u64 = 3;
/// Transfer staged damage and wait for a fenced flush before acknowledgement.
pub const PRESENT: u64 = 4;
/// One-byte result (zero for success).
pub const RESULT: u64 = 5;
/// Width, height in two little-endian u32s.
pub const GEOMETRY_RESULT: u64 = 6;
/// Test-only request to stall, then exit without a reply; absent from production builds.
pub const TEST_STALL_THEN_EXIT: u64 = 7;

/// A screen rectangle, in pixels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    /// Left edge.
    pub x: u32,
    /// Top edge.
    pub y: u32,
    /// Non-zero width in pixels.
    pub width: u32,
    /// Non-zero height in pixels.
    pub height: u32,
}
impl Region {
    /// Validate pitch-independent client byte length against the one-page transport.
    pub fn bytes(self) -> Option<usize> {
        let n = self.width.checked_mul(self.height)?.checked_mul(4)? as usize;
        (1..=FRAME_BYTES).contains(&n).then_some(n)
    }
    /// Encode a rectangle write.
    pub fn message(self) -> IpcMessage {
        let mut m = IpcMessage {
            label: WRITE,
            length: 16,
            ..Default::default()
        };
        for (chunk, num) in
            m.data[..16]
                .chunks_exact_mut(4)
                .zip([self.x, self.y, self.width, self.height])
        {
            chunk.copy_from_slice(&num.to_le_bytes());
        }
        m
    }
    /// Decode a grant-free, flags-free rectangle write.
    pub fn decode(m: &IpcMessage) -> Option<Self> {
        if m.label != WRITE || m.length != 16 || m.cap_count != 0 || m.flags != 0 {
            return None;
        }
        let read = |i: usize| u32::from_le_bytes(m.data[i..i + 4].try_into().unwrap());
        let r = Self {
            x: read(0),
            y: read(4),
            width: read(8),
            height: read(12),
        };
        r.bytes().map(|_| r)
    }
}
/// Encode a driver result.
pub fn result(ok: bool) -> IpcMessage {
    let mut m = IpcMessage {
        label: RESULT,
        length: 1,
        ..Default::default()
    };
    m.data[0] = u8::from(!ok);
    m
}
/// Encode device geometry.
pub fn geometry(width: u32, height: u32) -> IpcMessage {
    let mut m = IpcMessage {
        label: GEOMETRY_RESULT,
        length: 8,
        ..Default::default()
    };
    m.data[..4].copy_from_slice(&width.to_le_bytes());
    m.data[4..8].copy_from_slice(&height.to_le_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn region_transport_rejects_oversized_or_ambiguous_payloads() {
        let r = Region {
            x: 8,
            y: 17,
            width: 32,
            height: 32,
        };
        assert_eq!(r.bytes(), Some(FRAME_BYTES));
        assert_eq!(Region::decode(&r.message()), Some(r));
        for r in [
            Region { width: 0, ..r },
            Region { height: 33, ..r },
            Region {
                height: u32::MAX,
                ..r
            },
        ] {
            assert_eq!(Region::decode(&r.message()), None);
        }
        for m in [
            IpcMessage {
                flags: 1,
                ..r.message()
            },
            IpcMessage {
                length: 15,
                ..r.message()
            },
            IpcMessage {
                cap_count: 1,
                ..r.message()
            },
            IpcMessage {
                label: PRESENT,
                ..r.message()
            },
        ] {
            assert_eq!(Region::decode(&m), None);
        }
    }
}
