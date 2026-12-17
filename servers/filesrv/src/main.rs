#![no_std]
#![no_main]
#![deny(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;
use ruzt_abi::{cptr_path, CapRights, CapTransferSlot, ErrorCode};
use ruzt_fs::{Access, Edit, Error, Handle, Kind, ObjectId};
use ruzt_fs_protocol::{Operation, Request, Response, Status};

#[cfg(not(feature = "dev-volume"))]
use ruzt_fs::{Limits, MemoryStore};
#[cfg(feature = "dev-volume")]
mod disk;

const REQUEST: u64 = 0;
const MEMORY: u64 = 1;
const REPLY: u64 = 5;
const FRAME: u64 = 6;
const GRANTS: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Resource {
    Object(Handle),
    Edit { edit: Edit, file: Handle },
}
#[derive(Clone, Copy)]
struct Grant {
    badge: u64,
    resource: Resource,
    expires: Option<u64>,
}
struct Service {
    #[cfg(not(feature = "dev-volume"))]
    store: MemoryStore,
    #[cfg(feature = "dev-volume")]
    store: disk::Mounted,
    grants: Vec<Option<Grant>>,
    next_badge: u64,
}

fn template(index: usize) -> u64 {
    cptr_path(&[3 + (index / 256) as u8, index as u8]).unwrap()
}

#[no_mangle]
#[allow(unsafe_code, reason = "one executable entry point")]
pub extern "C" fn _start() -> ! {
    ruzt_runtime::runtime_init(main)
}

fn main() -> ! {
    for slot in [3, 4] {
        ruzt_ipc::create_cnode(MEMORY, slot, 8).expect("create filesystem grant table");
    }
    let mut grants = Vec::new();
    grants
        .try_reserve_exact(GRANTS)
        .expect("reserve bounded filesystem grant records");
    grants.resize(GRANTS, None);
    let mut service = Service {
        #[cfg(feature = "dev-volume")]
        store: disk::Mounted::open(),
        #[cfg(not(feature = "dev-volume"))]
        store: MemoryStore::new(Limits::default()).expect("create volatile filesystem"),
        grants,
        next_badge: 1,
    };
    #[cfg(not(feature = "dev-volume"))]
    ruzt_runtime::debug_print(format_args!("filesrv: volatile native filesystem ready\n"));
    loop {
        service.reap_edits();
        let deadline = service
            .grants
            .iter()
            .flatten()
            .filter_map(|grant| grant.expires)
            .min();
        let event = match deadline {
            Some(deadline) => ruzt_ipc::wait_any_with_caps_until(&[REQUEST], REPLY, 2, deadline),
            None => ruzt_ipc::wait_any_with_caps(&[REQUEST], REPLY, 2),
        };
        let message = match event {
            Ok(event) if event.kind == ruzt_abi::WAIT_MESSAGE => event.message,
            Ok(_) => ruzt_runtime::syscall::exit(0),
            Err(ErrorCode::TimedOut) => continue,
            Err(ErrorCode::NotFound | ErrorCode::InvalidCap) => ruzt_runtime::syscall::exit(0),
            Err(_) => continue,
        };
        if message.cap_count != 2 {
            for index in 0..u64::from(message.cap_count) {
                discard(REPLY + index);
            }
            continue;
        }
        #[cfg(feature = "qemu-sealed-broker-remount-test")]
        if message.sender_badge == 0 && message.label == ruzt_fs_protocol::TEST_CUT_AFTER_ANCHOR {
            disk::CUT_AFTER_ANCHOR.store(true, core::sync::atomic::Ordering::Relaxed);
            discard(FRAME);
            let _ = reply(Response::status(Status::Ok), None);
            discard(REPLY);
            continue;
        }
        #[cfg(feature = "qemu-sealed-volume-test")]
        if message.sender_badge == 0 && message.label == ruzt_fs_protocol::TEST_CUT_BEFORE_ANCHOR {
            disk::CUT_SEALED_BARRIERS.store(2, core::sync::atomic::Ordering::Relaxed);
            discard(FRAME);
            let _ = reply(Response::status(Status::Ok), None);
            discard(REPLY);
            continue;
        }
        #[cfg(feature = "qemu-volume-test")]
        if message.sender_badge == 0 && message.label == ruzt_fs_protocol::TEST_CUT_AFTER_FLUSH {
            disk::CUT_AFTER_FLUSH.store(true, core::sync::atomic::Ordering::Relaxed);
            discard(FRAME);
            let _ = reply(Response::status(Status::Ok), None);
            discard(REPLY);
            continue;
        }
        #[cfg(any(feature = "qemu-test", feature = "qemu-volume-test"))]
        if message.sender_badge == 0 && message.label == ruzt_fs_protocol::TEST_EXIT {
            ruzt_runtime::syscall::exit(23);
        }
        #[cfg(feature = "qemu-test")]
        if message.sender_badge == 0 && message.label == ruzt_fs_protocol::TEST_EXPIRE_EDITS {
            let expiry = ruzt_runtime::syscall::monotonic_ns().unwrap() + 50_000_000;
            for grant in service.grants.iter_mut().flatten() {
                if grant.expires.is_some() {
                    grant.expires = Some(expiry);
                }
            }
            discard(FRAME);
            let _ = reply(Response::status(Status::Ok), None);
            discard(REPLY);
            continue;
        }
        #[cfg(feature = "qemu-test")]
        if message.sender_badge == 0 && message.label == ruzt_fs_protocol::TEST_REVOKED_BUFFER {
            let deadline = ruzt_runtime::syscall::monotonic_ns()
                .expect("read buffer fixture clock")
                + 50_000_000;
            ruzt_runtime::syscall::sleep_until(deadline).expect("delay buffer fixture");
            assert_eq!(
                ruzt_ipc::read_frame(FRAME, 0, &mut [0u8; 1]),
                Err(ErrorCode::InvalidCap)
            );
            discard(FRAME);
            let _ = reply(Response::status(Status::BadRequest), None);
            discard(REPLY);
            continue;
        }
        let mut scratch = [0u8; 4096];
        let result = Request::decode(&message)
            .map_err(|_| Status::BadRequest)
            .and_then(|request| {
                let count = (usize::from(request.name_len) + usize::from(request.new_name_len))
                    .max(request.count as usize)
                    .max(1);
                ruzt_ipc::read_frame(FRAME, 0, &mut scratch[..count])
                    .map_err(|_| Status::BadRequest)?;
                service.handle(message.sender_badge, request, &mut scratch)
            });
        discard(FRAME);
        match result {
            Ok((response, grant)) => {
                // The service processes requests serially. On an uncertain
                // write, discard the session before exposing any dirty state.
                #[cfg(feature = "dev-volume")]
                if service.store.save().is_err() {
                    ruzt_runtime::syscall::exit(24);
                }
                let sent = reply(
                    response,
                    grant.map(|index| (index, service.grants[index].unwrap().badge)),
                );
                // An undelivered Begin reply must not strand a private edit or
                // consume the bounded edit quota until the lease expires.
                if sent.is_err() {
                    if let Some(index) = grant {
                        if let Some(Grant {
                            resource: Resource::Edit { edit, .. },
                            ..
                        }) = service.grants[index]
                        {
                            service.abort_edit(edit);
                        }
                    }
                }
            }
            Err(status) => {
                let _ = reply(Response::status(status), None);
            }
        }
        discard(REPLY);
    }
}

fn discard(cap: u64) {
    match ruzt_ipc::delete(cap) {
        Ok(()) | Err(ErrorCode::InvalidCap) => {}
        Err(error) => panic!("release RPC grant: {error:?}"),
    }
}

fn reply(response: Response, grant: Option<(usize, u64)>) -> Result<(), ErrorCode> {
    let mut message = response.message();
    if let Some((index, badge)) = grant {
        message.cap_count = 1;
        message.caps[0] = CapTransferSlot {
            cptr: template(index),
            rights: CapRights::WRITE.union(CapRights::GRANT),
            badge,
        };
    }
    let deadline = ruzt_runtime::syscall::monotonic_ns()
        .expect("read filesystem reply clock")
        .saturating_add(100_000_000);
    ruzt_ipc::send_until(REPLY, &message, deadline)
}

impl Service {
    fn abort_edit(&mut self, edit: Edit) {
        self.store
            .abort(edit)
            .expect("abort retained filesystem edit");
        self.invalidate(|resource| matches!(resource, Resource::Edit { edit: candidate, .. } if candidate == edit));
    }
    fn reap_edits(&mut self) {
        let now = ruzt_runtime::syscall::monotonic_ns().expect("read filesystem lease clock");
        loop {
            let expired = self
                .grants
                .iter()
                .flatten()
                .find(|grant| grant.expires.is_some_and(|deadline| deadline <= now));
            let Some(Grant {
                resource: Resource::Edit { edit, .. },
                ..
            }) = expired.copied()
            else {
                break;
            };
            self.abort_edit(edit);
        }
    }
    fn reserve(&mut self) -> Result<(usize, u64), Status> {
        let index = self
            .grants
            .iter()
            .position(Option::is_none)
            .ok_or(Status::NoSpace)?;
        let badge = self.next_badge;
        let next = badge.checked_add(1).ok_or(Status::NoSpace)?;
        ruzt_ipc::mint(
            REQUEST,
            template(index),
            CapRights::WRITE.union(CapRights::GRANT),
            badge,
        )
        .map_err(|_| Status::NoMemory)?;
        self.next_badge = next;
        Ok((index, badge))
    }
    fn invalidate(&mut self, matches: impl Fn(Resource) -> bool) {
        for index in 0..self.grants.len() {
            if self.grants[index].is_some_and(|grant| matches(grant.resource)) {
                self.grants[index] = None;
                ruzt_ipc::revoke(template(index)).expect("revoke retired filesystem authority");
                discard(template(index));
            }
        }
    }
    fn handle(
        &mut self,
        badge: u64,
        request: Request,
        scratch: &mut [u8; 4096],
    ) -> Result<(Response, Option<usize>), Status> {
        let now = ruzt_runtime::syscall::monotonic_ns().map_err(|_| Status::BadRequest)?;
        let lease = now.saturating_add(ruzt_fs_protocol::EDIT_LEASE_NS);
        // The unbadged supervisor endpoint is never delegated to clients.
        // Even a full-access root folder handle is not volume administration.
        if matches!(
            request.operation,
            Operation::SnapshotRetain | Operation::SnapshotNext | Operation::SnapshotRelease
        ) {
            if badge != 0 {
                return Err(Status::Denied);
            }
            #[cfg(feature = "dev-volume")]
            return self
                .store
                .snapshot_admin(request)
                .map(|response| (response, None));
            #[cfg(not(feature = "dev-volume"))]
            return Err(Status::Unavailable);
        }
        let resource = if badge == 0 {
            None
        } else {
            let grant = self
                .grants
                .iter_mut()
                .flatten()
                .find(|grant| grant.badge == badge)
                .ok_or(Status::Denied)?;
            if let Some(deadline) = &mut grant.expires {
                if *deadline <= now {
                    return Err(Status::Denied);
                }
                *deadline = lease;
            }
            Some(grant.resource)
        };
        if (resource.is_none()) != (request.operation == Operation::Root) {
            return Err(Status::Denied);
        }
        let object = match resource {
            Some(Resource::Object(object)) => Some(object),
            _ => None,
        };
        let editing = match resource {
            Some(Resource::Edit { edit, file }) => Some((edit, file)),
            _ => None,
        };
        let reserved = if matches!(request.operation, Operation::Create | Operation::Begin) {
            Some(self.reserve()?)
        } else {
            None
        };
        let result = self.operate(request, object, editing, scratch);
        let (response, new_resource) = match result {
            Ok(result) => result,
            Err(error) => {
                if let Some((index, _)) = reserved {
                    discard(template(index));
                }
                return Err(error.into());
            }
        };
        let Some(new_resource) = new_resource else {
            return Ok((response, None));
        };
        if let Some(index) = self
            .grants
            .iter()
            .position(|entry| entry.is_some_and(|grant| grant.resource == new_resource))
        {
            if let Some((unused, _)) = reserved {
                discard(template(unused));
            }
            return Ok((response, Some(index)));
        }
        let (index, badge) = if let Some(reserved) = reserved {
            reserved
        } else {
            self.reserve()?
        };
        self.grants[index] = Some(Grant {
            badge,
            resource: new_resource,
            expires: if matches!(new_resource, Resource::Edit { .. }) {
                Some(lease)
            } else {
                None
            },
        });
        Ok((response, Some(index)))
    }
    fn operate(
        &mut self,
        request: Request,
        object: Option<Handle>,
        editing: Option<(Edit, Handle)>,
        scratch: &mut [u8; 4096],
    ) -> Result<(Response, Option<Resource>), Error> {
        use Operation::*;
        let mut granted = None;
        let mut response = Response::status(Status::Ok);
        match request.operation {
            SnapshotRetain | SnapshotNext | SnapshotRelease => return Err(Error::Denied),
            Root => {
                let root = self.store.root();
                response = Response::object(self.store.info(root)?, root.access() as u8);
                granted = Some(Resource::Object(root));
            }
            Lookup | Create => {
                let folder = object.ok_or(Error::Denied)?;
                let name = core::str::from_utf8(&scratch[..usize::from(request.name_len)])
                    .map_err(|_| Error::InvalidName)?;
                let child = if request.operation == Lookup {
                    self.store.lookup(folder, name)?
                } else {
                    self.store.create(
                        folder,
                        name,
                        if request.kind == 1 {
                            Kind::File
                        } else {
                            Kind::Folder
                        },
                    )?
                };
                response = Response::object(self.store.info(child)?, child.access() as u8);
                granted = Some(Resource::Object(child));
            }
            Restrict => {
                let handle = object
                    .ok_or(Error::Denied)?
                    .restrict(Access::from_bits(request.access)?)?;
                response = Response::object(self.store.info(handle)?, handle.access() as u8);
                granted = Some(Resource::Object(handle));
            }
            Info => {
                let handle = object
                    .or(editing.map(|(_, file)| file))
                    .ok_or(Error::Denied)?;
                response = Response::object(self.store.info(handle)?, handle.access() as u8);
                response.edit = editing.is_some();
            }
            Read => {
                let file = object.ok_or(Error::Denied)?;
                let (count, version) =
                    self.store
                        .read(file, request.value, &mut scratch[..request.count as usize])?;
                ruzt_ipc::write_frame(FRAME, 0, &scratch[..count]).map_err(|_| Error::Bounds)?;
                response = Response::object(self.store.info(file)?, file.access() as u8);
                response.count = count as u32;
                response.info.as_mut().unwrap().version = version;
            }
            Begin => {
                let file = object.ok_or(Error::Denied)?;
                let edit = self.store.begin_edit(file, request.expected_version)?;
                response = Response::object(self.store.info(file)?, file.access() as u8);
                response.edit = true;
                granted = Some(Resource::Edit { edit, file });
            }
            Write => {
                self.store.edit_write(
                    editing.ok_or(Error::Denied)?.0,
                    request.value,
                    &scratch[..request.count as usize],
                )?;
            }
            Resize => {
                self.store
                    .edit_resize(editing.ok_or(Error::Denied)?.0, request.value)?;
            }
            Commit => {
                let (edit, file) = editing.ok_or(Error::Denied)?;
                response = Response::object(self.store.commit(edit)?, file.access() as u8);
                self.invalidate(|resource| matches!(resource, Resource::Edit { edit: candidate, .. } if candidate == edit));
            }
            Abort => {
                let edit = editing.ok_or(Error::Denied)?.0;
                self.store.abort(edit)?;
                self.invalidate(|resource| matches!(resource, Resource::Edit { edit: candidate, .. } if candidate == edit));
            }
            Rename => {
                let first = usize::from(request.name_len);
                let last = first + usize::from(request.new_name_len);
                let old =
                    core::str::from_utf8(&scratch[..first]).map_err(|_| Error::InvalidName)?;
                let new =
                    core::str::from_utf8(&scratch[first..last]).map_err(|_| Error::InvalidName)?;
                self.store.rename(object.ok_or(Error::Denied)?, old, new)?;
            }
            Remove => {
                let name = core::str::from_utf8(&scratch[..usize::from(request.name_len)])
                    .map_err(|_| Error::InvalidName)?;
                let removed = self.store.remove(object.ok_or(Error::Denied)?, name)?;
                self.invalidate(|resource| match resource {
                    Resource::Object(handle) => handle.object_id() == removed,
                    Resource::Edit { file, .. } => file.object_id() == removed,
                });
            }
            Next => {
                if let Some(entry) = self
                    .store
                    .next_entry(object.ok_or(Error::Denied)?, ObjectId(request.value))?
                {
                    let name = entry.name.as_str().as_bytes();
                    ruzt_ipc::write_frame(FRAME, 0, name).map_err(|_| Error::Bounds)?;
                    response = Response::object(entry.info, 0);
                    response.count = name.len() as u32;
                } else {
                    response = Response::status(Status::End);
                }
            }
        }
        Ok((response, granted))
    }
}
