//! Development-only mount of a host-created RuztFS v0 volume. No formatting
//! path is available in the guest. The supervisor delegates one block session.
use ruzt_abi::{block, ErrorCode, IpcMessage, WAIT_MESSAGE};
use ruzt_fs::MemoryStore;
#[cfg(not(any(feature = "qemu-sealed-volume-test", feature = "brokered-volume")))]
use ruzt_volume::Volume;
use ruzt_volume::{Block, Device};
#[cfg(feature = "brokered-volume")]
mod brokered;
#[cfg(feature = "brokered-volume")]
mod remote_anchor;
#[cfg(feature = "qemu-sealed-broker-remount-test")]
pub(crate) use remote_anchor::CUT_AFTER_ANCHOR;
#[cfg(all(feature = "qemu-sealed-volume-test", not(feature = "brokered-volume")))]
mod sealed_fixture;
#[cfg(all(feature = "qemu-sealed-normal-test", not(feature = "brokered-volume")))]
mod unlock;

const SEND: u64 = 7;
const RECV: u64 = 8;
const FRAME: u64 = 9;
#[derive(Clone, Copy)]
pub struct Disk(u64);
#[cfg(feature = "qemu-volume-test")]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "qemu-volume-test")]
pub static CUT_AFTER_FLUSH: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "qemu-sealed-volume-test")]
pub static CUT_SEALED_BARRIERS: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

fn exchange(request: &IpcMessage) -> Result<IpcMessage, ErrorCode> {
    let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(block::RPC_TIMEOUT_NS);
    ruzt_ipc::send_until(SEND, request, deadline)?;
    let event = ruzt_ipc::wait_any_until(&[RECV], deadline)?;
    if event.kind != WAIT_MESSAGE {
        return Err(ErrorCode::NotFound);
    }
    Ok(event.message)
}

fn operation(operation: u64, index: u64) -> Result<(), ErrorCode> {
    let request = block::Request {
        operation,
        sector: index.checked_mul(8).ok_or(ErrorCode::BadMessage)?,
        sectors: if operation == block::FLUSH { 0 } else { 8 },
    };
    if exchange(&request.message())? != block::response(block::OK) {
        return Err(ErrorCode::BadMessage);
    }
    Ok(())
}
impl Device for Disk {
    type Error = ErrorCode;
    fn blocks(&self) -> u64 {
        self.0
    }
    fn read(&mut self, index: u64, out: &mut Block) -> Result<(), ErrorCode> {
        operation(block::READ, index)?;
        ruzt_ipc::read_frame(FRAME, 0, out)
    }
    fn write(&mut self, index: u64, data: &Block) -> Result<(), ErrorCode> {
        ruzt_ipc::write_frame(FRAME, 0, data)?;
        operation(block::WRITE, index)
    }
    fn flush(&mut self) -> Result<(), ErrorCode> {
        operation(block::FLUSH, 0)?;
        #[cfg(feature = "qemu-sealed-volume-test")]
        if CUT_SEALED_BARRIERS
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            == Ok(1)
        {
            ruzt_runtime::debug_print(format_args!(
                "filesrv: sealed checkpoint flushed; fixture interrupted before external publication\n"
            ));
            ruzt_runtime::syscall::exit(37);
        }
        #[cfg(feature = "qemu-volume-test")]
        if CUT_AFTER_FLUSH.load(Ordering::Relaxed) {
            // Stop this service before the checkpoint write. The host boots a
            // fresh guest and checks the last acknowledged document.
            ruzt_runtime::debug_print(format_args!(
                "filesrv: interrupted replacement after data flush before checkpoint publication\n"
            ));
            #[cfg(feature = "qemu-remount-test")]
            {
                // Leave a read accepted on the old block session with NO
                // receiver for its reply. Do not use this shared frame again.
                let read = block::Request {
                    operation: block::READ,
                    sector: 0,
                    sectors: 8,
                };
                let deadline =
                    ruzt_runtime::syscall::monotonic_ns()?.saturating_add(block::RPC_TIMEOUT_NS);
                ruzt_ipc::send_until(SEND, &read.message(), deadline)?;
                ruzt_runtime::debug_print(format_args!(
                    "filesrv: left an accepted block read without a reply receiver\n"
                ));
            }
            ruzt_runtime::syscall::exit(25);
        }
        Ok(())
    }
}

#[cfg(not(any(feature = "qemu-sealed-volume-test", feature = "brokered-volume")))]
pub struct Mounted(Volume<Disk>);
#[cfg(all(feature = "qemu-sealed-volume-test", not(feature = "brokered-volume")))]
pub struct Mounted(sealed_fixture::FixtureVolume);
#[cfg(feature = "brokered-volume")]
pub struct Mounted(brokered::BrokeredVolume);

#[cfg(not(any(feature = "qemu-sealed-volume-test", feature = "brokered-volume")))]
fn classify(error: ruzt_volume::Error<ErrorCode>) -> ruzt_fs_protocol::Status {
    use ruzt_fs_protocol::Status;
    use ruzt_volume::Error;
    match error {
        Error::Full => Status::NoSpace,
        Error::Memory => Status::NoMemory,
        Error::NotFound => Status::NotFound,
        Error::Dirty => Status::Conflict,
        _ => ruzt_runtime::syscall::exit(24),
    }
}
#[cfg(feature = "brokered-volume")]
use brokered::classify;
#[cfg(all(feature = "qemu-sealed-volume-test", not(feature = "brokered-volume")))]
use sealed_fixture::classify;
impl Mounted {
    /// Snapshot operations require a clean durable generation. Operational
    /// failures with an uncertain write are never reported as success.
    pub fn snapshot_admin(
        &mut self,
        request: ruzt_fs_protocol::Request,
    ) -> Result<ruzt_fs_protocol::Response, ruzt_fs_protocol::Status> {
        use ruzt_fs_protocol::{Operation, Response, Status};
        let generation = match request.operation {
            Operation::SnapshotRetain => self.0.snapshot().map_err(classify)?,
            Operation::SnapshotNext => self
                .snapshots()?
                .find(|g| *g > request.value)
                .ok_or(Status::End)?,
            Operation::SnapshotRelease => {
                self.0.release(request.value).map_err(classify)?;
                return Ok(Response::status(Status::Ok));
            }
            _ => return Err(Status::BadRequest),
        };
        // The generic reply is status-only: both generation-returning methods
        // have a fixed-width response in the caller's shared RPC frame.
        ruzt_ipc::write_frame(super::FRAME, 0, &generation.to_le_bytes())
            .map_err(|_| Status::BadRequest)?;
        Ok(Response::status(Status::Ok))
    }
    fn snapshots(&self) -> Result<impl Iterator<Item = u64> + '_, ruzt_fs_protocol::Status> {
        #[cfg(not(any(feature = "qemu-sealed-volume-test", feature = "brokered-volume")))]
        return Ok(self.0.snapshots());
        #[cfg(any(feature = "qemu-sealed-volume-test", feature = "brokered-volume"))]
        self.0.snapshots().map_err(classify)
    }

    pub fn save(&mut self) -> Result<(), ()> {
        self.0.save().map_err(|_| ())
    }

    pub fn open() -> Self {
        let count = if cfg!(feature = "brokered-volume") {
            4
        } else {
            3
        };
        let deadline = ruzt_runtime::syscall::monotonic_ns()
            .expect("read block startup clock")
            .saturating_add(block::RPC_TIMEOUT_NS);
        let event = ruzt_ipc::wait_any_with_caps_until(&[super::REQUEST], SEND, count, deadline)
            .expect("receive block session");
        let grant = event.message;
        assert_eq!(
            (
                event.kind,
                event.index,
                grant.sender_badge,
                grant.cap_count,
                grant.label,
                grant.length,
                grant.flags
            ),
            (WAIT_MESSAGE, 0, 0, count, 0, 0, 0)
        );
        #[cfg(feature = "brokered-volume")]
        {
            use ruzt_abi::CapRights;
            let rw = CapRights::READ.union(CapRights::WRITE);
            for (i, (cap, rights)) in grant
                .caps
                .iter()
                .zip([CapRights::WRITE, CapRights::READ, rw, CapRights::WRITE])
                .enumerate()
            {
                assert_eq!(
                    (cap.cptr, cap.rights, cap.badge),
                    (SEND + i as u64, rights, 0)
                );
            }
            ruzt_ipc::move_cap(10, brokered::READY)
                .expect("separate ready grant from reserved broker slots");
        }
        let geometry = exchange(&IpcMessage {
            label: block::GEOMETRY,
            ..IpcMessage::default()
        })
        .expect("block geometry");
        let sectors = u64::from_le_bytes(geometry.data[..8].try_into().unwrap());
        assert_eq!(geometry, block::geometry(sectors, false, true));
        assert_eq!(sectors % 8, 0);
        #[cfg(feature = "brokered-volume")]
        return Self(brokered::mount(Disk(sectors / 8)));
        #[cfg(all(feature = "qemu-sealed-volume-test", not(feature = "brokered-volume")))]
        return Self(sealed_fixture::mount(Disk(sectors / 8)));
        #[cfg(not(any(feature = "qemu-sealed-volume-test", feature = "brokered-volume")))]
        {
            let volume = match Volume::mount(Disk(sectors / 8)) {
                Ok(volume) => volume,
                Err(ruzt_volume::Error::Corrupt | ruzt_volume::Error::TooSmall) => {
                    // A failed mount is never authorization to initialize or repair.
                    ruzt_runtime::debug_print(format_args!(
                        "filesrv: invalid native volume refused without modifying media\n"
                    ));
                    ruzt_runtime::syscall::exit(26);
                }
                Err(error) => {
                    ruzt_runtime::debug_print(format_args!(
                        "filesrv: native volume mount failed: {error:?}\n"
                    ));
                    ruzt_runtime::syscall::exit(26);
                }
            };
            ruzt_runtime::debug_print(format_args!(
                "filesrv: mounted unencrypted RuztFS v0 development volume\n"
            ));
            Self(volume)
        }
    }
}
impl core::ops::Deref for Mounted {
    type Target = MemoryStore;
    fn deref(&self) -> &MemoryStore {
        self.0.store().expect("live mount")
    }
}
impl core::ops::DerefMut for Mounted {
    fn deref_mut(&mut self) -> &mut MemoryStore {
        self.0.store_mut().expect("live mount")
    }
}
