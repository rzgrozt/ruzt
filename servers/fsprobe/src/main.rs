//! Unprivileged native filesystem acceptance client, packaged only by its fixture.
#![no_std]
#![no_main]
#![deny(unsafe_code)]

use ruzt_abi::{CapRights, ErrorCode, IpcMessage, RetypeKind};
use ruzt_fs_client::Client;
use ruzt_fs_protocol::{Operation as Op, Request, Response, Status};

const FOLDER: u64 = 0;
const MEMORY: u64 = 1;
const DONE: u64 = 2;
const REPLY: u64 = 3;
const FRAME: u64 = 4;
const FILE: u64 = 5;
const FIRST: u64 = 6;
const SECOND: u64 = 7;
const READ_FOLDER: u64 = 8;
const READ_FILE: u64 = 9;
const TEMP: u64 = 10;

#[no_mangle]
#[allow(unsafe_code, reason = "one executable entry point")]
pub extern "C" fn _start() -> ! {
    ruzt_runtime::runtime_init(main)
}

fn call(client: &Client, cap: u64, request: Request, input: &[u8], dest: Option<u64>) -> Response {
    client
        .call(cap, request, input, dest)
        .expect("native filesystem RPC")
        .response
}
fn named(operation: Op, name: &[u8]) -> Request {
    let mut request = Request::new(operation);
    request.name_len = name.len() as u16;
    request
}
fn data(operation: Op, bytes: usize) -> Request {
    let mut request = Request::new(operation);
    request.count = bytes as u32;
    request
}
fn begin(version: u64) -> Request {
    let mut request = Request::new(Op::Begin);
    request.expected_version = version;
    request
}

fn main() -> ! {
    ruzt_ipc::retype(MEMORY, REPLY, RetypeKind::Endpoint).unwrap();
    ruzt_ipc::retype(MEMORY, FRAME, RetypeKind::Frame).unwrap();
    let client = Client {
        reply: REPLY,
        frame: FRAME,
    };
    // Neither a global filesystem root nor a sibling folder is ambient authority.
    let mut forged = Request::new(Op::Root).message();
    forged.sender_badge = 0;
    assert_eq!(
        client
            .exchange(FOLDER, forged, Some(TEMP))
            .unwrap()
            .response
            .status,
        Status::Denied
    );
    assert_eq!(
        call(
            &client,
            FOLDER,
            named(Op::Lookup, b"secret.txt"),
            b"secret.txt",
            Some(TEMP)
        )
        .status,
        Status::NotFound
    );
    assert_eq!(
        call(
            &client,
            FOLDER,
            named(Op::Lookup, b"../Private"),
            b"../Private",
            Some(TEMP)
        )
        .status,
        Status::InvalidName
    );
    // Kernel copies enforce bounds and attenuation without exposing shared mappings.
    assert_eq!(
        ruzt_ipc::read_frame(FRAME, 4090, &mut [0; 8]),
        Err(ErrorCode::BadMessage)
    );
    assert_eq!(
        ruzt_ipc::read_frame(REPLY, 0, &mut [0; 1]),
        Err(ErrorCode::InvalidCap)
    );
    ruzt_ipc::mint(FRAME, TEMP, CapRights::READ, 0).unwrap();
    assert_eq!(
        ruzt_ipc::write_frame(TEMP, 0, b"x"),
        Err(ErrorCode::CapRightsViolation)
    );
    ruzt_ipc::delete(TEMP).unwrap();
    let deadline = ruzt_runtime::syscall::monotonic_ns().unwrap() + 20_000_000;
    let mut undelivered = IpcMessage {
        cap_count: 1,
        ..IpcMessage::default()
    };
    undelivered.caps[0] = ruzt_abi::CapTransferSlot {
        cptr: FRAME,
        rights: CapRights::READ,
        badge: 0,
    };
    assert_eq!(
        ruzt_ipc::send_until(REPLY, &undelivered, deadline),
        Err(ErrorCode::TimedOut)
    );
    assert_eq!(
        ruzt_ipc::wait_any_until(&[REPLY], 0),
        Err(ErrorCode::TimedOut)
    );

    let mut create = named(Op::Create, b"notes.txt");
    create.kind = 1;
    let created = call(&client, FOLDER, create, b"notes.txt", Some(FILE));
    assert_eq!(created.status, Status::Ok);
    let identity = created.info.unwrap().id;
    assert_eq!(
        call(&client, FILE, begin(1), b"", Some(FIRST)).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, FIRST, data(Op::Write, 8), b"original", None).status,
        Status::Ok
    );
    assert_eq!(call(&client, FILE, data(Op::Read, 64), b"", None).count, 0);
    assert_eq!(
        call(&client, FIRST, Request::new(Op::Commit), b"", None)
            .info
            .unwrap()
            .version,
        2
    );
    assert_eq!(
        ruzt_ipc::send_until(FIRST, &IpcMessage::default(), 0),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        call(&client, FILE, begin(2), b"", Some(FIRST)).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, FILE, begin(2), b"", Some(SECOND)).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, FIRST, Request::new(Op::Resize), b"", None).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, FIRST, data(Op::Write, 10), b"first save", None).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, SECOND, data(Op::Write, 6), b"racing", None).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, FIRST, Request::new(Op::Commit), b"", None)
            .info
            .unwrap()
            .version,
        3
    );
    assert_eq!(
        call(&client, SECOND, Request::new(Op::Commit), b"", None).status,
        Status::Conflict
    );
    assert_eq!(
        call(&client, SECOND, Request::new(Op::Abort), b"", None).status,
        Status::Ok
    );
    let mut rename = named(Op::Rename, b"notes.txt");
    rename.new_name_len = 11;
    assert_eq!(
        call(&client, FOLDER, rename, b"notes.txtrenamed.txt", None).status,
        Status::Ok
    );
    assert_eq!(
        call(&client, FILE, Request::new(Op::Info), b"", None)
            .info
            .unwrap()
            .id,
        identity
    );
    let read = call(&client, FILE, data(Op::Read, 64), b"", None);
    assert_eq!((read.status, read.count), (Status::Ok, 10));
    let mut contents = [0; 10];
    client.read_buffer(&mut contents).unwrap();
    assert_eq!(&contents, b"first save");
    let mut restrict = Request::new(Op::Restrict);
    restrict.access = 1;
    assert_eq!(
        call(&client, FOLDER, restrict, b"", Some(READ_FOLDER)).status,
        Status::Ok
    );
    assert_eq!(
        call(
            &client,
            READ_FOLDER,
            named(Op::Lookup, b"renamed.txt"),
            b"renamed.txt",
            Some(READ_FILE)
        )
        .status,
        Status::Ok
    );
    assert_eq!(
        call(&client, READ_FILE, begin(3), b"", Some(TEMP)).status,
        Status::Denied
    );
    assert_eq!(
        call(&client, READ_FOLDER, create, b"notes.txt", Some(TEMP)).status,
        Status::Denied
    );
    assert_eq!(
        call(&client, READ_FILE, data(Op::Read, 64), b"", None).status,
        Status::Ok
    );
    ruzt_runtime::debug_print(format_args!("fsprobe: scoped documents, atomic saves, conflicts, rename and read-only grants verified\n"));
    ruzt_ipc::send(
        DONE,
        &IpcMessage {
            label: 1,
            ..IpcMessage::default()
        },
    )
    .unwrap();
    ruzt_runtime::syscall::exit(0)
}
