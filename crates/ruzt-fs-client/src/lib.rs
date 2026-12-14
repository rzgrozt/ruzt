//! Bounded native RPC transport. Capability slots stay explicit in the client.
#![no_std]
#![forbid(unsafe_code)]

use ruzt_abi::{CapRights, CapTransferSlot, ErrorCode, IpcMessage, WAIT_MESSAGE};
use ruzt_fs_protocol::{Operation, Request, Response};

/// Use a private reply endpoint and frame for one outstanding call at a time.
/// A transport failure can follow a committed change. Check the document
/// version or folder contents before deciding whether to retry a mutation.
pub struct Client {
    pub reply: u64,
    pub frame: u64,
}
pub struct GrantedCap {
    pub cptr: u64,
    pub badge: u64,
}
pub struct Reply {
    pub response: Response,
    pub grant: Option<GrantedCap>,
}

impl Client {
    pub fn call(
        &self,
        authority: u64,
        request: Request,
        input: &[u8],
        destination: Option<u64>,
    ) -> Result<Reply, ErrorCode> {
        Request::decode(&request.message())?;
        let returns_grant = matches!(
            request.operation,
            Operation::Root
                | Operation::Lookup
                | Operation::Create
                | Operation::Restrict
                | Operation::Begin
        );
        if returns_grant != destination.is_some() {
            return Err(ErrorCode::BadMessage);
        }
        let required = match request.operation {
            Operation::Lookup | Operation::Create | Operation::Remove => {
                usize::from(request.name_len)
            }
            Operation::Rename => usize::from(request.name_len) + usize::from(request.new_name_len),
            Operation::Write => request.count as usize,
            _ => 0,
        };
        if input.len() != required {
            return Err(ErrorCode::BadMessage);
        }
        ruzt_ipc::write_frame(self.frame, 0, input)?;
        self.exchange(authority, request.message(), destination)
    }

    pub fn exchange(
        &self,
        authority: u64,
        mut message: IpcMessage,
        destination: Option<u64>,
    ) -> Result<Reply, ErrorCode> {
        message.cap_count = 2;
        message.caps[0] = CapTransferSlot {
            cptr: self.reply,
            rights: CapRights::WRITE.union(CapRights::GRANT),
            badge: 0,
        };
        message.caps[1] = CapTransferSlot {
            cptr: self.frame,
            rights: CapRights::READ.union(CapRights::WRITE),
            badge: 0,
        };
        let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(2_000_000_000);
        ruzt_ipc::send_until(authority, &message, deadline)?;
        let event = match ruzt_ipc::wait_any_with_caps_until(
            &[self.reply],
            destination.unwrap_or(0),
            u8::from(destination.is_some()),
            deadline,
        ) {
            Ok(event) if event.kind == WAIT_MESSAGE => event,
            result => {
                // Withdraw the service's grants before this transport is reused.
                // A delayed reply or frame write belongs to the previous call.
                let reply_cleanup = ruzt_ipc::revoke(self.reply);
                let frame_cleanup = ruzt_ipc::revoke(self.frame);
                reply_cleanup?;
                frame_cleanup?;
                return Err(result.err().unwrap_or(ErrorCode::NotFound));
            }
        };
        let parsed = Response::decode(&event.message).and_then(|response| {
            if event.message.cap_count
                != u8::from(
                    destination.is_some() && response.status == ruzt_fs_protocol::Status::Ok,
                )
            {
                Err(ErrorCode::BadMessage)
            } else {
                Ok(response)
            }
        });
        let response = match parsed {
            Ok(response) => response,
            Err(error) => {
                if event.message.cap_count == 1 {
                    let _ = ruzt_ipc::delete(event.message.caps[0].cptr);
                }
                return Err(error);
            }
        };
        let grant = if event.message.cap_count == 1 {
            Some(GrantedCap {
                cptr: event.message.caps[0].cptr,
                badge: event.message.caps[0].badge,
            })
        } else {
            None
        };
        Ok(Reply { response, grant })
    }

    pub fn read_buffer(&self, bytes: &mut [u8]) -> Result<(), ErrorCode> {
        ruzt_ipc::read_frame(self.frame, 0, bytes)
    }
}
