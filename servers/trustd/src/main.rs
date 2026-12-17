//! Volume-scoped userspace broker for a pre-provisioned PCR-policy TPM2 NV index.
#![no_std]
#![no_main]
use ruzt_tpm2 as tpm;

use ruzt_abi::{
    trust::{
        self, Commitment, Publish, ANCHOR_CONFLICT, ANCHOR_DENIED, ANCHOR_EMPTY, ANCHOR_PUBLISHED,
        ANCHOR_RECHECK, BROKER_CONFIG_BYTES, BROKER_CONFIG_SLOT, BROKER_PUBLISH_SLOT, BROKER_READY,
        BROKER_REPLY_SLOT, BROKER_REQUEST_SLOT, BROKER_TPM_SLOT, GET_ANCHOR, PUBLISH_ANCHOR,
    },
    IpcMessage, WAIT_ENDPOINT_CLOSED, WAIT_MESSAGE,
};
use ruzt_runtime::syscall::{exit, monotonic_ns};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    ruzt_runtime::runtime_init(main)
}

struct Config {
    index: u32,
    pcr: [u8; 3],
    volume: [u8; 16],
    policy: Option<[u8; 32]>,
}

impl Config {
    fn read(role: u64) -> Option<Self> {
        if role == trust::BROKER_BIND_ENROLLMENT {
            let mut bytes = [0; trust::ENROLLMENT_BYTES];
            ruzt_ipc::read_frame(BROKER_CONFIG_SLOT, 0, &mut bytes).ok()?;
            let record = trust::Enrollment::decode(&bytes).ok()?;
            return Some(Self {
                index: record.anchor_index,
                pcr: trust::AUTHENTICATED_BOOT_PCRS,
                volume: record.volume_id,
                policy: Some(record.anchor_policy),
            });
        }
        if !cfg!(feature = "fixture-provision") || role != trust::BROKER_BIND_CONFIG {
            return None;
        }

        let mut data = [0u8; BROKER_CONFIG_BYTES];
        ruzt_ipc::read_frame(BROKER_CONFIG_SLOT, 0, &mut data).ok()?;
        let index = u32::from_le_bytes(data[..4].try_into().ok()?);
        let pcr: [u8; 3] = data[4..7].try_into().ok()?;
        let volume = data[7..].try_into().ok()?;
        // Only an explicit experimental BIOS PCR9 or authenticated UEFI 4/7/9 policy.
        // The NV index itself authenticates PolicyPCR against enrollment.
        let approved = pcr == [0x90, 2, 0] || (cfg!(feature = "fixture-pcr9") && pcr == [0, 2, 0]);
        (tpm::allowed_index(index) && approved).then_some(Self {
            index,
            pcr,
            volume,
            policy: None,
        })
    }
}

fn reply(label: u64) -> IpcMessage {
    IpcMessage {
        label,
        ..IpcMessage::default()
    }
}
fn send(message: &IpcMessage) {
    const DEADLINE_NS: u64 = 5_000_000_000;
    let Ok(now) = monotonic_ns() else {
        exit(1);
    };
    if ruzt_ipc::send_until(BROKER_REPLY_SLOT, message, now.saturating_add(DEADLINE_NS)).is_err() {
        exit(1);
    }
}

struct Broker {
    config: Config,
    local: tpm::Locality,
    fenced: bool,
}
impl Broker {
    fn observe(&mut self) -> tpm::Result<Option<Commitment>> {
        let raw = self.local.read_anchor(self.config.index, self.config.pcr)?;
        // Zero initialization must be explicitly written at provisioning. Unknown,
        // uninitialized, malformed or inaccessible NV is NEVER equivalent to empty.
        if raw == [0; trust::COMMITMENT_BYTES] {
            return Ok(None);
        }
        let bound = Commitment::decode(&raw).map_err(|_| tpm::Error::Protocol)?;
        if bound.volume_id != self.config.volume {
            return Err(tpm::Error::Protocol);
        }
        Ok(Some(bound))
    }
    fn receive(&mut self, request: &IpcMessage) -> IpcMessage {
        if request.length != 0 || request.cap_count != 0 {
            return reply(ANCHOR_DENIED);
        }
        match request.label {
            GET_ANCHOR => match self.observe() {
                Ok(root) => {
                    self.fenced = false;
                    root.map(Commitment::reply)
                        .unwrap_or_else(|| reply(ANCHOR_EMPTY))
                }
                Err(_) => {
                    self.fenced = true;
                    reply(ANCHOR_RECHECK)
                }
            },
            PUBLISH_ANCHOR if !self.fenced => {
                let mut frame = [0; trust::PUBLISH_BYTES];
                if ruzt_ipc::read_frame(BROKER_PUBLISH_SLOT, 0, &mut frame).is_err() {
                    return reply(ANCHOR_DENIED);
                }
                let Ok(proposal) = Publish::decode(&frame) else {
                    return reply(ANCHOR_DENIED);
                };
                if proposal.next.volume_id != self.config.volume {
                    return reply(ANCHOR_DENIED);
                }
                // Single owner and one request at a time. An external owner must not
                // concurrently write this index or replace its enrolled policy.
                let Ok(current) = self.observe() else {
                    self.fenced = true;
                    return reply(ANCHOR_RECHECK);
                };
                if proposal.expected != current {
                    return reply(ANCHOR_CONFLICT);
                }
                self.fenced = true;
                if self
                    .local
                    .write_anchor(self.config.index, self.config.pcr, &proposal.next.encode())
                    .is_err()
                    || self.observe() != Ok(Some(proposal.next))
                {
                    return reply(ANCHOR_RECHECK);
                }
                self.fenced = false;
                reply(ANCHOR_PUBLISHED)
            }
            PUBLISH_ANCHOR => reply(ANCHOR_RECHECK),
            _ => reply(ANCHOR_DENIED),
        }
    }
}

fn main() -> ! {
    // Startup IPC is only available to the boot supervisor until ready. The
    // 4-cap start packet has no room for configuration; receive one READ-only
    // config frame into its dedicated empty slot before enabling the endpoint.
    let Ok(now) = monotonic_ns() else {
        exit(2);
    };
    let Ok(event) = ruzt_ipc::wait_any_with_caps_until(
        &[BROKER_REQUEST_SLOT],
        BROKER_CONFIG_SLOT,
        1,
        now.saturating_add(trust::BOOT_HANDSHAKE_TIMEOUT_NS),
    ) else {
        exit(2);
    };
    if event.kind != WAIT_MESSAGE {
        exit(2);
    }
    let start = event.message;
    if start.length != 0 || start.cap_count != 1 {
        exit(2);
    }
    let Some(config) = Config::read(start.label) else {
        exit(2);
    };
    let mapped = ruzt_driver_sdk::map_mmio(BROKER_TPM_SLOT, 0x6200_0000, true)
        .expect("broker locality lease");
    let local = tpm::Locality::acquire(mapped).expect("broker request TPM locality");
    local
        .verify_index(config.index, config.policy.as_ref())
        .expect("validated PCR-only WRITEALL NV index");
    let mut broker = Broker {
        config,
        local,
        fenced: true,
    };
    broker.observe().expect("trusted NV initial read");
    broker.fenced = false;
    send(&reply(BROKER_READY));
    loop {
        match ruzt_ipc::wait_any(&[BROKER_REQUEST_SLOT]) {
            Ok(event) if event.kind == WAIT_MESSAGE => send(&broker.receive(&event.message)),
            Ok(event) if event.kind == WAIT_ENDPOINT_CLOSED => {
                drop(broker);
                exit(0);
            }
            _ => {
                drop(broker);
                exit(1);
            }
        }
    }
}
