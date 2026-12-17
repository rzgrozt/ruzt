//! Admission checks for a supervised encrypted mount. This is not a
//! detached signature verifier and intentionally does not provision media.
use core::num::NonZeroU64;
use ruzt_abi::trust::Commitment;
use ruzt_abi::{
    trust::{self, Enrollment},
    ErrorCode, IpcMessage,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct EnrollmentDomain {
    pub realm: [u8; 16],
    pub epoch: NonZeroU64,
}

/// Old mount evidence. It is not a substitute for the selected TPM NV root.
/// Only a previously admitted session can construct an instance.
#[derive(Clone, Copy)]
pub struct Floor {
    descriptor: Enrollment,
    domain: EnrollmentDomain,
    commitment: Commitment,
}
impl Floor {
    pub fn commitment(&self) -> Commitment {
        self.commitment
    }
}

/// Only a nonempty broker reply for this exact verified enrollment is
/// admissible. Reentry rejects changing enrollment, going backward, or
/// accepting a different tag at an already observed sequence.
pub(crate) fn admit(
    enrolled: Enrollment,
    domain: EnrollmentDomain,
    reply: &IpcMessage,
    prior: Option<Floor>,
) -> Result<Floor, ErrorCode> {
    if reply.flags != 0 || reply.sender_badge != 0 {
        return Err(ErrorCode::BadMessage);
    }
    let current = trust::decode_anchor_reply(reply)?.ok_or(ErrorCode::NotFound)?;
    if current.volume_id != enrolled.volume_id {
        return Err(ErrorCode::CapRightsViolation);
    }
    if let Some(prior) = prior {
        if prior.descriptor != enrolled
            || prior.domain != domain
            || current.sequence < prior.commitment.sequence
            || (current.sequence == prior.commitment.sequence && current != prior.commitment)
        {
            return Err(ErrorCode::CapRightsViolation);
        }
    }
    Ok(Floor {
        descriptor: enrolled,
        domain,
        commitment: current,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: EnrollmentDomain = EnrollmentDomain {
        realm: [1; 16],
        epoch: NonZeroU64::MIN,
    };
    const RECORD: Enrollment = Enrollment {
        volume_id: [1; 16],
        anchor_index: 0x0150_0020,
        seed_handle: 0x8100_0020,
        header_hash: [2; 32],
        anchor_policy: [3; 32],
        recovery_permitted: true,
    };
    fn root(sequence: u64, tag: u8) -> Commitment {
        Commitment {
            volume_id: RECORD.volume_id,
            sequence: NonZeroU64::new(sequence).unwrap(),
            root_tag: [tag; 16],
        }
    }

    #[test]
    fn refuses_empty_wrong_volume_bootstrap_and_uncertain_replies() {
        let mut reply = root(9, 1).reply();
        let mut wrong = root(9, 1);
        wrong.volume_id = [2; 16];
        assert!(admit(RECORD, DOMAIN, &wrong.reply(), None).is_err());
        for label in [
            trust::ANCHOR_EMPTY,
            trust::ANCHOR_DENIED,
            trust::ANCHOR_RECHECK,
            trust::ANCHOR_PUBLISHED,
        ] {
            assert!(admit(
                RECORD,
                DOMAIN,
                &IpcMessage {
                    label,
                    ..IpcMessage::default()
                },
                None
            )
            .is_err());
        }
        reply.cap_count = 1;
        assert!(admit(RECORD, DOMAIN, &reply, None).is_err());
        reply.cap_count = 0;
        reply.sender_badge = 7;
        assert!(admit(RECORD, DOMAIN, &reply, None).is_err());
    }
    #[test]
    fn reentry_checks_descriptor_exact_tag_and_monotonic_sequence() {
        let floor = admit(RECORD, DOMAIN, &root(9, 1).reply(), None).unwrap();
        assert!(admit(RECORD, DOMAIN, &root(9, 1).reply(), Some(floor)).is_ok());
        assert!(admit(RECORD, DOMAIN, &root(10, 2).reply(), Some(floor)).is_ok());
        assert!(admit(RECORD, DOMAIN, &root(9, 2).reply(), Some(floor)).is_err());
        assert!(admit(RECORD, DOMAIN, &root(8, 1).reply(), Some(floor)).is_err());
        let wrong_epoch = EnrollmentDomain {
            realm: DOMAIN.realm,
            epoch: NonZeroU64::new(2).unwrap(),
        };
        assert!(admit(RECORD, wrong_epoch, &root(10, 2).reply(), Some(floor)).is_err());
        let mut changed = RECORD;
        changed.anchor_index += 1;
        assert!(admit(changed, DOMAIN, &root(10, 2).reply(), Some(floor)).is_err());
        changed = RECORD;
        changed.recovery_permitted = false;
        assert!(admit(changed, DOMAIN, &root(10, 2).reply(), Some(floor)).is_err());
    }
}
