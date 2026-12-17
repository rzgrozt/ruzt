//! Architecture-neutral pending state for a native notification.
use crate::{CapRights, CapSlot, CapType, NotificationId};
use ruzt_abi::ErrorCode;

/// One pending event. Several signals before a successful poll coalesce.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NotificationState(bool);

impl NotificationState {
    /// A newly allocated or reset notification.
    pub const EMPTY: Self = Self(false);

    /// Record a signal when it was not delivered directly to a waiter.
    pub fn signal(&mut self) {
        self.0 = true;
    }

    /// Consume a pending signal exactly once. The caller serializes access
    /// with signal delivery and any architecture-specific waiter registration.
    pub fn take(&mut self) -> bool {
        core::mem::take(&mut self.0)
    }
}

/// Resolve the kind and rights of a previously looked-up live slot.
pub fn notification_authority(
    slot: CapSlot,
    required: CapRights,
) -> Result<NotificationId, ErrorCode> {
    let CapType::Notification(id) = slot.cap_type else {
        return Err(ErrorCode::InvalidCap);
    };
    if !slot.rights.contains(required) {
        return Err(ErrorCode::CapRightsViolation);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_signal_coalesces_and_is_consumed_once() {
        let mut state = NotificationState::EMPTY;
        assert!(!state.take());
        state.signal();
        state.signal();
        assert!(state.take());
        assert!(!state.take());
        state.signal();
        assert!(state.take());
    }

    #[test]
    fn kind_and_rights_do_not_confuse_absent_and_attenuated_caps() {
        let read = CapSlot {
            cap_type: CapType::Notification(NotificationId(7)),
            rights: CapRights::READ,
            badge: 0,
        };
        assert_eq!(
            notification_authority(read, CapRights::READ),
            Ok(NotificationId(7))
        );
        assert_eq!(
            notification_authority(read, CapRights::WRITE),
            Err(ErrorCode::CapRightsViolation)
        );
        assert_eq!(
            notification_authority(crate::NULL_SLOT, CapRights::READ),
            Err(ErrorCode::InvalidCap)
        );
    }
}
