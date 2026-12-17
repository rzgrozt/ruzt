//! Native filesystem RPC. Authority comes only from the invoked endpoint's
//! authenticated badge. Each request transfers a reply endpoint and RAM frame.
#![no_std]
#![forbid(unsafe_code)]

use ruzt_abi::{ErrorCode, IpcMessage};
use ruzt_fs::{Error, Info, Kind, MAX_NAME_BYTES};

pub const RESULT: u64 = 0x100;
pub const TEST_REVOKED_BUFFER: u64 = 0x1000;
pub const TEST_EXIT: u64 = 0x1001;
pub const TEST_EXPIRE_EDITS: u64 = 0x1002;
pub const TEST_CUT_AFTER_FLUSH: u64 = 0x1003;
pub const TEST_CUT_BEFORE_ANCHOR: u64 = 0x1004;
pub const TEST_CUT_AFTER_ANCHOR: u64 = 0x1005;
/// Save transactions expire after this much inactivity. Document handles persist.
pub const EDIT_LEASE_NS: u64 = 30_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum Operation {
    Root = 1,
    Lookup = 2,
    Create = 3,
    Info = 4,
    Read = 5,
    Begin = 6,
    Write = 7,
    Resize = 8,
    Commit = 9,
    Abort = 10,
    Rename = 11,
    Restrict = 12,
    Next = 13,
    Remove = 14,
    /// Supervisor-only; returns the pinned generation as 8 little-endian frame bytes.
    SnapshotRetain = 15,
    /// Supervisor-only; returns the first retained generation strictly above value.
    SnapshotNext = 16,
    /// Supervisor-only; release the nonzero generation supplied in value.
    SnapshotRelease = 17,
}

impl TryFrom<u64> for Operation {
    type Error = ErrorCode;
    fn try_from(value: u64) -> Result<Self, ErrorCode> {
        Ok(match value {
            1 => Self::Root,
            2 => Self::Lookup,
            3 => Self::Create,
            4 => Self::Info,
            5 => Self::Read,
            6 => Self::Begin,
            7 => Self::Write,
            8 => Self::Resize,
            9 => Self::Commit,
            10 => Self::Abort,
            11 => Self::Rename,
            12 => Self::Restrict,
            13 => Self::Next,
            14 => Self::Remove,
            15 => Self::SnapshotRetain,
            16 => Self::SnapshotNext,
            17 => Self::SnapshotRelease,
            _ => return Err(ErrorCode::BadMessage),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub operation: Operation,
    pub value: u64,
    pub count: u32,
    pub name_len: u16,
    pub new_name_len: u16,
    pub expected_version: u64,
    pub access: u8,
    pub kind: u8,
}

impl Request {
    pub fn new(operation: Operation) -> Self {
        Self {
            operation,
            value: 0,
            count: 0,
            name_len: 0,
            new_name_len: 0,
            expected_version: 0,
            access: 0,
            kind: 0,
        }
    }
    pub fn message(self) -> IpcMessage {
        let mut message = IpcMessage {
            label: self.operation as u64,
            length: 32,
            cap_count: 2,
            ..IpcMessage::default()
        };
        message.data[..8].copy_from_slice(&self.value.to_le_bytes());
        message.data[8..12].copy_from_slice(&self.count.to_le_bytes());
        message.data[12..14].copy_from_slice(&self.name_len.to_le_bytes());
        message.data[14..16].copy_from_slice(&self.new_name_len.to_le_bytes());
        message.data[16..24].copy_from_slice(&self.expected_version.to_le_bytes());
        message.data[24] = self.access;
        message.data[25] = self.kind;
        message
    }
    pub fn decode(message: &IpcMessage) -> Result<Self, ErrorCode> {
        if message.length != 32
            || message.cap_count != 2
            || message.flags != 0
            || message.data[26..32] != [0; 6]
        {
            return Err(ErrorCode::BadMessage);
        }
        let request = Self {
            operation: Operation::try_from(message.label)?,
            value: u64::from_le_bytes(message.data[..8].try_into().unwrap()),
            count: u32::from_le_bytes(message.data[8..12].try_into().unwrap()),
            name_len: u16::from_le_bytes(message.data[12..14].try_into().unwrap()),
            new_name_len: u16::from_le_bytes(message.data[14..16].try_into().unwrap()),
            expected_version: u64::from_le_bytes(message.data[16..24].try_into().unwrap()),
            access: message.data[24],
            kind: message.data[25],
        };
        use Operation::*;
        let named = matches!(request.operation, Lookup | Create | Rename | Remove);
        let renamed = request.operation == Rename;
        if (named && !(1..=MAX_NAME_BYTES as u16).contains(&request.name_len))
            || (!named && request.name_len != 0)
            || (renamed && !(1..=MAX_NAME_BYTES as u16).contains(&request.new_name_len))
            || (!renamed && request.new_name_len != 0)
            || (!matches!(
                request.operation,
                Read | Write | Resize | Next | SnapshotNext | SnapshotRelease
            ) && request.value != 0)
            || (request.operation == SnapshotRelease && request.value == 0)
            || (!matches!(request.operation, Read | Write) && request.count != 0)
            || request.count > 4096
            || (request.operation != Begin && request.expected_version != 0)
            || (request.operation == Begin && request.expected_version == 0)
            || (request.operation != Restrict && request.access != 0)
            || (request.operation == Restrict && !(1..=3).contains(&request.access))
            || (request.operation != Create && request.kind != 0)
            || (request.operation == Create && ![1, 2].contains(&request.kind))
        {
            return Err(ErrorCode::BadMessage);
        }
        Ok(request)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Status {
    Ok = 0,
    Denied = 1,
    NotFound = 2,
    NotFolder = 3,
    NotFile = 4,
    InvalidName = 5,
    Exists = 6,
    NotEmpty = 7,
    Conflict = 8,
    Bounds = 9,
    NoSpace = 10,
    NoMemory = 11,
    StaleEdit = 12,
    BadRequest = 13,
    End = 14,
    Unavailable = 15,
}
impl From<Error> for Status {
    fn from(error: Error) -> Self {
        match error {
            Error::Denied => Self::Denied,
            Error::NotFound => Self::NotFound,
            Error::NotFolder => Self::NotFolder,
            Error::NotFile => Self::NotFile,
            Error::InvalidName => Self::InvalidName,
            Error::Exists => Self::Exists,
            Error::NotEmpty => Self::NotEmpty,
            Error::Conflict => Self::Conflict,
            Error::Bounds => Self::Bounds,
            Error::NoSpace => Self::NoSpace,
            Error::NoMemory => Self::NoMemory,
            Error::StaleEdit => Self::StaleEdit,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: Status,
    pub info: Option<Info>,
    pub count: u32,
    pub access: u8,
    pub edit: bool,
}
impl Response {
    pub fn status(status: Status) -> Self {
        Self {
            status,
            info: None,
            count: 0,
            access: 0,
            edit: false,
        }
    }
    pub fn object(info: Info, access: u8) -> Self {
        Self {
            info: Some(info),
            access,
            ..Self::status(Status::Ok)
        }
    }
    pub fn message(self) -> IpcMessage {
        let mut message = IpcMessage {
            label: RESULT,
            length: 32,
            ..IpcMessage::default()
        };
        message.data[..2].copy_from_slice(&(self.status as u16).to_le_bytes());
        message.data[3] = self.access;
        message.data[4..8].copy_from_slice(&self.count.to_le_bytes());
        if let Some(info) = self.info {
            message.data[2] = if self.edit {
                3
            } else {
                match info.kind {
                    Kind::File => 1,
                    Kind::Folder => 2,
                }
            };
            message.data[8..16].copy_from_slice(&info.id.0.to_le_bytes());
            message.data[16..24].copy_from_slice(&info.version.to_le_bytes());
            message.data[24..32].copy_from_slice(&info.bytes.to_le_bytes());
        }
        message
    }
    pub fn decode(message: &IpcMessage) -> Result<Self, ErrorCode> {
        if message.label != RESULT
            || message.length != 32
            || message.flags != 0
            || message.cap_count > 1
        {
            return Err(ErrorCode::BadMessage);
        }
        let status = match u16::from_le_bytes(message.data[..2].try_into().unwrap()) {
            0 => Status::Ok,
            1 => Status::Denied,
            2 => Status::NotFound,
            3 => Status::NotFolder,
            4 => Status::NotFile,
            5 => Status::InvalidName,
            6 => Status::Exists,
            7 => Status::NotEmpty,
            8 => Status::Conflict,
            9 => Status::Bounds,
            10 => Status::NoSpace,
            11 => Status::NoMemory,
            12 => Status::StaleEdit,
            13 => Status::BadRequest,
            14 => Status::End,
            15 => Status::Unavailable,
            _ => return Err(ErrorCode::BadMessage),
        };
        let tag = message.data[2];
        let access = message.data[3];
        let count = u32::from_le_bytes(message.data[4..8].try_into().unwrap());
        if count > 4096 || tag > 3 || access > 3 {
            return Err(ErrorCode::BadMessage);
        }
        let info = if tag == 0 {
            if message.data[8..32] != [0; 24] || count != 0 || access != 0 || message.cap_count != 0
            {
                return Err(ErrorCode::BadMessage);
            }
            None
        } else {
            Some(Info {
                id: ruzt_fs::ObjectId(u64::from_le_bytes(message.data[8..16].try_into().unwrap())),
                version: u64::from_le_bytes(message.data[16..24].try_into().unwrap()),
                bytes: u64::from_le_bytes(message.data[24..32].try_into().unwrap()),
                kind: if tag == 2 { Kind::Folder } else { Kind::File },
            })
        };
        if info.is_some_and(|info| {
            info.id.0 == 0 || info.version == 0 || (info.kind == Kind::Folder && info.bytes != 0)
        }) || (message.cap_count == 1 && access == 0)
            || (tag == 3 && access == 0)
        {
            return Err(ErrorCode::BadMessage);
        }
        if status != Status::Ok
            && (info.is_some() || count != 0 || access != 0 || message.cap_count != 0)
        {
            return Err(ErrorCode::BadMessage);
        }
        Ok(Self {
            status,
            info,
            count,
            access,
            edit: tag == 3,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_codec_rejects_ambient_ids_and_oversized_buffers() {
        let mut request = Request::new(Operation::Create);
        request.name_len = 255;
        request.kind = 1;
        assert_eq!(Request::decode(&request.message()), Ok(request));
        request.name_len = 256;
        assert_eq!(
            Request::decode(&request.message()),
            Err(ErrorCode::BadMessage)
        );
        let mut request = Request::new(Operation::Info);
        request.value = 42;
        assert_eq!(
            Request::decode(&request.message()),
            Err(ErrorCode::BadMessage)
        );
        let mut request = Request::new(Operation::Read);
        request.count = 4097;
        assert_eq!(
            Request::decode(&request.message()),
            Err(ErrorCode::BadMessage)
        );
    }
    #[test]
    fn snapshot_admin_requests_accept_only_their_cursor_or_generation() {
        let mut keep = Request::new(Operation::SnapshotRetain);
        assert_eq!(Request::decode(&keep.message()), Ok(keep));
        keep.value = 9;
        assert!(Request::decode(&keep.message()).is_err());
        let mut next = Request::new(Operation::SnapshotNext);
        next.value = u64::MAX;
        assert_eq!(Request::decode(&next.message()), Ok(next));
        next.count = 1;
        assert!(Request::decode(&next.message()).is_err());
        let mut release = Request::new(Operation::SnapshotRelease);
        assert!(Request::decode(&release.message()).is_err());
        release.value = 1;
        assert_eq!(Request::decode(&release.message()), Ok(release));
        let unavailable = Response::status(Status::Unavailable);
        assert_eq!(Response::decode(&unavailable.message()), Ok(unavailable));
    }
    #[test]
    fn response_codec_checks_status_and_capability_counts() {
        let response = Response::object(
            Info {
                id: ruzt_fs::ObjectId(7),
                version: 3,
                bytes: 512,
                kind: Kind::File,
            },
            1,
        );
        assert_eq!(Response::decode(&response.message()), Ok(response));
        let mut message = response.message();
        message.cap_count = 2;
        assert_eq!(Response::decode(&message), Err(ErrorCode::BadMessage));
        message = response.message();
        message.data[0] = 255;
        assert_eq!(Response::decode(&message), Err(ErrorCode::BadMessage));
    }
}
