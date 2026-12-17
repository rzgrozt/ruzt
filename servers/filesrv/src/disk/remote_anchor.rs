//! Private filesrv client of a separately authorized, volume-bound broker.
//! Trust comes from the supervisor's launch capabilities, never from media.
use ruzt_abi::{trust, ErrorCode, IpcMessage, WAIT_MESSAGE};
use ruzt_seal::VolumeId;
use ruzt_volume::sealed::{Anchor, Commitment};

#[cfg(feature = "qemu-sealed-broker-remount-test")]
pub(crate) static CUT_AFTER_ANCHOR: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

const REQUEST: u64 = 10;
const REPLY: u64 = 11;
const FRAME: u64 = 12;
const TIME_NS: u64 = 7_000_000_000;

#[derive(Debug)]
pub enum BrokerError {
    Transport(ErrorCode),
    Uncertain,
    Invalid,
}
impl From<ErrorCode> for BrokerError {
    fn from(error: ErrorCode) -> Self {
        Self::Transport(error)
    }
}

pub(super) struct RemoteAnchor {
    expected_volume: VolumeId,
    poisoned: bool,
    first: Option<Commitment>,
}

impl RemoteAnchor {
    /// Only called after receiving the dedicated session grants from the
    /// authenticated supervisor and copying the separately authorized unlock.
    pub(super) fn new(expected_volume: VolumeId, first: Option<Commitment>) -> Self {
        Self {
            expected_volume,
            poisoned: false,
            first,
        }
    }
    fn exchange(&mut self, label: u64) -> Result<IpcMessage, BrokerError> {
        if self.poisoned {
            return Err(BrokerError::Uncertain);
        }
        let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(TIME_NS);
        let operation = || {
            ruzt_ipc::send_until(
                REQUEST,
                &IpcMessage {
                    label,
                    ..IpcMessage::default()
                },
                deadline,
            )?;
            let event = ruzt_ipc::wait_any_until(&[REPLY], deadline)?;
            if event.kind != WAIT_MESSAGE
                || event.index != 0
                || event.message.cap_count != 0
                || event.message.flags != 0
                || event.message.sender_badge != 0
            {
                return Err(BrokerError::Invalid);
            }
            Ok(event.message)
        };
        let result = operation();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn wire(&self, value: Commitment) -> Result<trust::Commitment, BrokerError> {
        let wire = trust::Commitment::decode(&value.to_bytes())?;
        if wire.volume_id != self.expected_volume {
            return Err(BrokerError::Invalid);
        }
        Ok(wire)
    }
}

impl Anchor for RemoteAnchor {
    type Error = BrokerError;
    fn load(&mut self) -> Result<Option<Commitment>, Self::Error> {
        let reply = self.exchange(trust::GET_ANCHOR)?;
        let candidate = match trust::decode_anchor_reply(&reply) {
            Ok(None) => None,
            Ok(Some(root)) if root.volume_id == self.expected_volume => {
                Commitment::from_trusted_bytes(&root.encode())
            }
            _ => {
                self.poisoned = true;
                return Err(BrokerError::Invalid);
            }
        };
        if let Some(first) = self.first.take() {
            if candidate != Some(first) {
                self.poisoned = true;
                return Err(BrokerError::Invalid);
            }
        }
        Ok(candidate)
    }
    fn publish(&mut self, old: Option<Commitment>, next: Commitment) -> Result<(), Self::Error> {
        let request = trust::Publish {
            expected: old.map(|root| self.wire(root)).transpose()?,
            next: self.wire(next)?,
        };
        // A boot mount is never authority to provision a new anchor.
        if request.expected.is_none() {
            return Err(BrokerError::Invalid);
        }
        request.validate_sequence()?;
        ruzt_ipc::write_frame(FRAME, 0, &request.encode())?;
        let reply = self.exchange(trust::PUBLISH_ANCHOR)?;
        if reply.label != trust::ANCHOR_PUBLISHED || reply.length != 0 {
            self.poisoned = true;
            return Err(BrokerError::Uncertain);
        }
        // Verify the exact broker-visible result, not just a success code.
        // If transport or validation fails after publishing, the mount exits.
        if self.load()? != Some(next) {
            self.poisoned = true;
            return Err(BrokerError::Uncertain);
        }
        #[cfg(feature = "qemu-sealed-broker-remount-test")]
        if CUT_AFTER_ANCHOR.swap(false, core::sync::atomic::Ordering::Relaxed) {
            ruzt_runtime::debug_print(format_args!(
                "filesrv: TPM-backed replacement durable before client ACK; exiting the old session\n"
            ));
            ruzt_runtime::syscall::exit(38);
        }
        Ok(())
    }
}

// Remaining startup grants share a private message received before issuing
// any filesrv root authority. Grant #4 is a separate one-shot credential frame.
pub(super) const FIRST_SLOT: u64 = REQUEST;
pub(super) const CREDENTIAL_SLOT: u64 = 13;
