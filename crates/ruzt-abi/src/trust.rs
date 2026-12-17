//! Wire format for a private, volume-scoped trusted anchor broker.
//!
//! The caller cannot obtain authorization from these bytes. The broker must validate
//! kernel-authenticated endpoint rights, provision its own authoritative storage and
//! bind one private request frame to each writer session. A missing or poisoned
//! broker cannot authorize fallback or formatting.

use crate::{ErrorCode, IpcMessage};
use core::num::NonZeroU64;

/// Optional slot granted only to the trusted boot supervisor for the TPM TIS locality-0 lease.
pub const BOOT_TPM_LOCALITY: u64 = 50;

/// Client request (empty; no transferred caps).
pub const GET_ANCHOR: u64 = 1;
/// Client request (empty; consumes the already bound frame's first 97 bytes).
pub const PUBLISH_ANCHOR: u64 = 2;
/// A known initialized volume. Exactly one inline encoded commitment.
pub const ANCHOR: u64 = 3;
/// An authenticated broker knows that this volume has not been initialized.
pub const ANCHOR_EMPTY: u64 = 4;
/// Trusted storage committed and read back the next record; previous generation was expected.
pub const ANCHOR_PUBLISHED: u64 = 5;
/// Expected generation mismatched; no write was attempted.
pub const ANCHOR_CONFLICT: u64 = 6;
/// Commit outcome may be unknown; fence subsequent writes and re-read trusted storage.
pub const ANCHOR_RECHECK: u64 = 7;
/// Wrong caller, unusable request or invalid/unsupported anchor; may not format.
pub const ANCHOR_DENIED: u64 = 8;

/// Byte size of a serialized anchor.
pub const COMMITMENT_BYTES: usize = 48;
/// `old_present:u8, old:[u8;48], next:[u8;48]` in a single private session frame.
pub const PUBLISH_BYTES: usize = 1 + 2 * COMMITMENT_BYTES;
const FORMAT: &[u8; 8] = b"RZV1ANC\0";

/// Shape-checked root commitment. Decoding alone provides no authenticity or freshness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    /// Provisioned volume ID.
    pub volume_id: [u8; 16],
    /// Nonzero, monotonically increasing commitment sequence.
    pub sequence: NonZeroU64,
    /// Exact tag expected for the authenticated checkpoint.
    pub root_tag: [u8; 16],
}

impl Commitment {
    /// Encode in a canonical fixed-width, endian-independent representation.
    pub fn encode(self) -> [u8; COMMITMENT_BYTES] {
        let mut out = [0; COMMITMENT_BYTES];
        out[..8].copy_from_slice(FORMAT);
        out[8..24].copy_from_slice(&self.volume_id);
        out[24..32].copy_from_slice(&self.sequence.get().to_le_bytes());
        out[32..48].copy_from_slice(&self.root_tag);
        out
    }

    /// Reject truncated, oversized, unknown-version or zero-sequence commitments.
    pub fn decode(bytes: &[u8]) -> Result<Self, ErrorCode> {
        if bytes.len() != COMMITMENT_BYTES || &bytes[..8] != FORMAT {
            return Err(ErrorCode::BadMessage);
        }
        let sequence = bytes[24..32]
            .try_into()
            .map_err(|_| ErrorCode::BadMessage)?;
        Ok(Self {
            volume_id: bytes[8..24].try_into().map_err(|_| ErrorCode::BadMessage)?,
            sequence: NonZeroU64::new(u64::from_le_bytes(sequence)).ok_or(ErrorCode::BadMessage)?,
            root_tag: bytes[32..48]
                .try_into()
                .map_err(|_| ErrorCode::BadMessage)?,
        })
    }

    /// Produce an inline, cap-free reply. Sending it is meaningful only from the trusted broker.
    pub fn reply(self) -> IpcMessage {
        let mut message = IpcMessage {
            label: ANCHOR,
            length: COMMITMENT_BYTES as u16,
            ..IpcMessage::default()
        };
        message.data[..COMMITMENT_BYTES].copy_from_slice(&self.encode());
        message
    }
}

/// A wire-level conditional publish. The frame must be copied from a capability
/// exclusive to the session before validation (not reread during the TPM operation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Publish {
    /// Expected current anchor (only initial provisioning can have no predecessor).
    pub expected: Option<Commitment>,
    /// Proposed new commitment.
    pub next: Commitment,
}

impl Publish {
    /// Encode exactly 97 bytes with a zero placeholder when no predecessor exists.
    pub fn encode(self) -> [u8; PUBLISH_BYTES] {
        let mut bytes = [0; PUBLISH_BYTES];
        if let Some(old) = self.expected {
            bytes[0] = 1;
            bytes[1..1 + COMMITMENT_BYTES].copy_from_slice(&old.encode());
        }
        bytes[1 + COMMITMENT_BYTES..].copy_from_slice(&self.next.encode());
        bytes
    }

    /// Decode a canonical proposal. No actual write or authority check has occurred.
    pub fn decode(bytes: &[u8]) -> Result<Self, ErrorCode> {
        if bytes.len() != PUBLISH_BYTES {
            return Err(ErrorCode::BadMessage);
        }
        let old = &bytes[1..1 + COMMITMENT_BYTES];
        let expected = match bytes[0] {
            0 if old.iter().all(|&b| b == 0) => None,
            1 => Some(Commitment::decode(old)?),
            _ => return Err(ErrorCode::BadMessage),
        };
        let next = Commitment::decode(&bytes[1 + COMMITMENT_BYTES..])?;
        let proposal = Self { expected, next };
        proposal.validate_sequence()?;
        Ok(proposal)
    }

    /// Reject skipped or overflowing sequences and changes to the volume identity.
    /// The broker still must compare `expected` to trusted current state under its writer lock.
    pub fn validate_sequence(self) -> Result<(), ErrorCode> {
        let next = self.next;
        let valid = match self.expected {
            None => next.sequence == NonZeroU64::MIN,
            Some(old) => {
                old.volume_id == next.volume_id
                    && old.sequence.checked_add(1) == Some(next.sequence)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(ErrorCode::BadMessage)
        }
    }
}

/// Decode a cap-free reply from an already trusted broker endpoint.
/// Anything other than explicit empty/initialized is an error: do not treat timeout or
/// corruption like empty media.
pub fn decode_anchor_reply(message: &IpcMessage) -> Result<Option<Commitment>, ErrorCode> {
    if message.cap_count != 0 {
        return Err(ErrorCode::BadMessage);
    }
    match (message.label, usize::from(message.length)) {
        (ANCHOR, COMMITMENT_BYTES) => {
            Commitment::decode(&message.data[..COMMITMENT_BYTES]).map(Some)
        }
        (ANCHOR_EMPTY, 0) => Ok(None),
        _ => Err(ErrorCode::BadMessage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(number: u64) -> Commitment {
        Commitment {
            volume_id: [1; 16],
            sequence: NonZeroU64::new(number).unwrap(),
            root_tag: [2; 16],
        }
    }

    #[test]
    fn round_trip_initial_and_successor() {
        for proposal in [
            Publish {
                expected: None,
                next: record(1),
            },
            Publish {
                expected: Some(record(1)),
                next: record(2),
            },
        ] {
            assert_eq!(Publish::decode(&proposal.encode()), Ok(proposal));
            assert_eq!(
                decode_anchor_reply(&proposal.next.reply()),
                Ok(Some(proposal.next))
            );
        }
    }

    #[test]
    fn no_accept_on_truncated_noncanonical_or_mismatched_values() {
        let initial = Publish {
            expected: None,
            next: record(1),
        };
        let mut bytes = initial.encode();
        for cut in 0..PUBLISH_BYTES {
            assert!(Publish::decode(&bytes[..cut]).is_err());
        }
        bytes[1] = 1;
        assert!(Publish::decode(&bytes).is_err());
        let mut other = record(2);
        other.volume_id[0] ^= 1;
        for proposal in [
            Publish {
                expected: Some(record(1)),
                next: other,
            },
            Publish {
                expected: Some(record(2)),
                next: record(2),
            },
            Publish {
                expected: Some(record(1)),
                next: record(3),
            },
            Publish {
                expected: Some(record(u64::MAX)),
                next: record(1),
            },
            Publish {
                expected: None,
                next: record(2),
            },
        ] {
            assert!(Publish::decode(&proposal.encode()).is_err());
        }
    }

    #[test]
    fn recheck_or_failure_cannot_be_mistaken_for_an_empty_broker() {
        let mut msg = IpcMessage {
            label: ANCHOR_EMPTY,
            ..IpcMessage::default()
        };
        assert_eq!(decode_anchor_reply(&msg), Ok(None));
        msg.cap_count = 1;
        assert!(decode_anchor_reply(&msg).is_err());
        msg.cap_count = 0;
        for label in [
            ANCHOR,
            ANCHOR_CONFLICT,
            ANCHOR_DENIED,
            ANCHOR_RECHECK,
            ANCHOR_PUBLISHED,
        ] {
            msg.label = label;
            assert!(decode_anchor_reply(&msg).is_err());
        }
    }
}

/// Broker has validated its provisioned index and completed the initial authenticated read.
pub const BROKER_READY: u64 = 9;
/// Private broker receive endpoint.
pub const BROKER_REQUEST_SLOT: u64 = 0;
/// Private broker reply endpoint.
pub const BROKER_REPLY_SLOT: u64 = 1;
/// Read authority for a frame dedicated to this broker session.
pub const BROKER_PUBLISH_SLOT: u64 = 2;
/// Uncached TPM locality lease, never granted to filesrv.
pub const BROKER_TPM_SLOT: u64 = 3;
/// Read authority for the statically chosen broker configuration frame.
pub const BROKER_CONFIG_SLOT: u64 = 4;
/// Configuration prefix: index LE u32, SHA-256 PCR bitmask[3], enrolled volume ID[16].
pub const BROKER_CONFIG_BYTES: usize = 23;

/// Before granting the broker request endpoint to clients, the boot supervisor
/// sends one cap-only label-0 message delivering the immutable configuration frame.
pub const BROKER_BIND_CONFIG: u64 = 0;
