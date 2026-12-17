//! Native seat input. The event endpoint identifies the producer; payload
//! bytes neither grant access to hardware nor identify a trusted sender.
use crate::{ErrorCode, IpcMessage};

/// Keyboard or relative pointer, discovered from the device's event bitmaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A keyboard producing Linux key codes.
    Keyboard,
    /// Relative X/Y mouse with buttons.
    Pointer,
}
/// Physical key transition; repetition is distinct from a fresh press.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyState {
    /// Key is up.
    Released,
    /// Initial key down.
    Pressed,
    /// Hardware repeat while held.
    Repeat,
}
/// A normalized event from one source, published only on a completed report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Raw layout-independent Linux key code, not text.
    Key {
        /// Linux key code.
        code: u16,
        /// Physical transition.
        state: KeyState,
    },
    /// Linux BTN_MOUSE family.
    Button {
        /// Button code.
        code: u16,
        /// Current button state.
        pressed: bool,
    },
    /// Relative pixels before desktop acceleration/clamping.
    Motion {
        /// Positive is right.
        dx: i32,
        /// Positive is down.
        dy: i32,
    },
    /// Relative vertical wheel detents (positive up).
    Wheel {
        /// Signed detents.
        steps: i32,
    },
    /// Lost synchronization or restarted device: release held state for this source.
    Reset,
}
/// Startup receive-only supervisor control endpoint.
pub const CONTROL: u64 = 0;
/// Startup send-only private event endpoint.
pub const EVENTS: u64 = 1;
/// Startup PCI function lease.
pub const DEVICE: u64 = 2;
/// Startup DMA allocation budget.
pub const MEMORY: u64 = 3;
/// Fixture-only request on a supervisor-owned control endpoint.
pub const TEST_EXIT: u64 = 0x4910;
/// Invalid supervisor command.
pub const BAD_REQUEST: u64 = 0x4911;
/// Driver exit status when a live consumer fails to accept a whole report
/// batch before its deadline. The supervisor must deliver a source reset.
pub const STALLED_CONSUMER: u32 = 21;
const READY: u64 = 0x4900;
const EVENT: u64 = 0x4901;
fn packet(label: u64, bytes: &[u8]) -> IpcMessage {
    let mut m = IpcMessage {
        label,
        length: bytes.len() as u16,
        ..IpcMessage::default()
    };
    m.data[..bytes.len()].copy_from_slice(bytes);
    m
}
fn data(m: &IpcMessage, label: u64) -> Result<&[u8], ErrorCode> {
    if m.label != label || m.flags != 0 || m.cap_count != 0 {
        return Err(ErrorCode::BadMessage);
    }
    m.data
        .get(..usize::from(m.length))
        .ok_or(ErrorCode::BadMessage)
}
impl Source {
    /// Encode startup readiness after queue initialization.
    pub fn ready(self) -> IpcMessage {
        packet(READY, &[if self == Self::Keyboard { 0 } else { 1 }])
    }
    /// Validate a startup packet from the driver's dedicated endpoint.
    pub fn from_ready(m: &IpcMessage) -> Result<Self, ErrorCode> {
        match data(m, READY)? {
            [0] => Ok(Self::Keyboard),
            [1] => Ok(Self::Pointer),
            _ => Err(ErrorCode::BadMessage),
        }
    }
    /// Validate a report against the source established at startup.
    pub fn decode(self, m: &IpcMessage) -> Result<Event, ErrorCode> {
        match data(m, EVENT)? {
            [0, lo, hi, state] if self == Self::Keyboard => {
                let code = u16::from_le_bytes([*lo, *hi]);
                if !(1..0x100).contains(&code) {
                    return Err(ErrorCode::BadMessage);
                }
                Ok(Event::Key {
                    code,
                    state: match *state {
                        0 => KeyState::Released,
                        1 => KeyState::Pressed,
                        2 => KeyState::Repeat,
                        _ => return Err(ErrorCode::BadMessage),
                    },
                })
            }
            [1, lo, hi, pressed] if self == Self::Pointer && *pressed <= 1 => {
                let code = u16::from_le_bytes([*lo, *hi]);
                if !(0x110..=0x11f).contains(&code) {
                    return Err(ErrorCode::BadMessage);
                }
                Ok(Event::Button {
                    code,
                    pressed: *pressed == 1,
                })
            }
            [2, body @ ..] if self == Self::Pointer && body.len() == 8 => Ok(Event::Motion {
                dx: i32::from_le_bytes(body[..4].try_into().unwrap()),
                dy: i32::from_le_bytes(body[4..].try_into().unwrap()),
            }),
            [3, body @ ..] if self == Self::Pointer && body.len() == 4 => Ok(Event::Wheel {
                steps: i32::from_le_bytes(body.try_into().unwrap()),
            }),
            [4] => Ok(Event::Reset),
            _ => Err(ErrorCode::BadMessage),
        }
    }
}
impl Event {
    /// Encode one event without capability grants.
    pub fn message(self) -> IpcMessage {
        match self {
            Self::Key { code, state } => {
                let [a, b] = code.to_le_bytes();
                packet(EVENT, &[0, a, b, state as u8])
            }
            Self::Button { code, pressed } => {
                let [a, b] = code.to_le_bytes();
                packet(EVENT, &[1, a, b, u8::from(pressed)])
            }
            Self::Motion { dx, dy } => {
                let mut bytes = [2; 9];
                bytes[1..5].copy_from_slice(&dx.to_le_bytes());
                bytes[5..].copy_from_slice(&dy.to_le_bytes());
                packet(EVENT, &bytes)
            }
            Self::Wheel { steps } => {
                let mut bytes = [3; 5];
                bytes[1..].copy_from_slice(&steps.to_le_bytes());
                packet(EVENT, &bytes)
            }
            Self::Reset => packet(EVENT, &[4]),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_checks_source_fields_and_lengths() {
        for (s, e) in [
            (
                Source::Keyboard,
                Event::Key {
                    code: 57,
                    state: KeyState::Released,
                },
            ),
            (Source::Pointer, Event::Motion { dx: -4, dy: 6 }),
            (
                Source::Pointer,
                Event::Button {
                    code: 0x110,
                    pressed: true,
                },
            ),
            (Source::Pointer, Event::Wheel { steps: -4 }),
        ] {
            let mut m = e.message();
            assert_eq!(s.decode(&m), Ok(e));
            let other = if s == Source::Keyboard {
                Source::Pointer
            } else {
                Source::Keyboard
            };
            assert!(other.decode(&m).is_err());
            m.cap_count = 1;
            assert!(s.decode(&m).is_err());
            m.cap_count = 0;
            m.length -= 1;
            assert!(s.decode(&m).is_err());
        }
    }
}
