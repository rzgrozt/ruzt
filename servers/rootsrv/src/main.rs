#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "authorized-storage")]
#[cfg_attr(
    not(feature = "qemu-strict-storage-test"),
    allow(
        dead_code,
        reason = "requires an explicit verified operator flow, never the default boot"
    )
)]
mod authorized_mount;
mod block_service;
#[cfg(all(
    feature = "qemu-sealed-brokered-test",
    not(feature = "qemu-strict-storage-test")
))]
mod broker_fixture;
mod display_service;
mod file_service;
mod input_service;
mod pci_service;
#[cfg(feature = "qemu-fp-peer-test")]
mod qemu_fp_peer;
#[cfg(feature = "qemu-strict-storage-test")]
mod strict_storage_fixture;
mod tile;

use ruzt_abi::{
    console, CapRights, CapTransferSlot, ErrorCode, IpcMessage, PciAddress, RetypeKind,
    FRAME_BYTES, PROCESS_ADDRESS_SPACE, PROCESS_EXITED, PROCESS_FAULTED, ROOTSRV_CONSOLE_FRAME,
    ROOTSRV_CONSOLE_NOTIFICATION, ROOTSRV_CONSOLE_PROCESS, ROOTSRV_CONSOLE_PROGRAM,
    ROOTSRV_CONSOLE_REPLY, ROOTSRV_CONSOLE_REQUEST, ROOTSRV_FRAMEBUFFER, ROOTSRV_IRQ_CONTROL,
    ROOTSRV_KEYBOARD_DATA, ROOTSRV_KEYBOARD_IRQ, ROOTSRV_PCI_CONTROL, ROOTSRV_UART_DATA,
    ROOTSRV_UART_IRQ_ENABLE, ROOTSRV_UART_IRQ_IDENTIFY, ROOTSRV_UART_STATUS, ROOTSRV_UNTYPED,
    WAIT_ENDPOINT_CLOSED, WAIT_IRQ, WAIT_MESSAGE, WAIT_NOTIFICATION, WAIT_PROCESS_EXITED,
};
use ruzt_runtime::{debug_print, runtime_init};

const CONSOLE_BUFFER: u64 = 0x5000_0000;
const LOCAL_BUDGET: u64 = 11;
const CONSOLE_BUDGET: u64 = 12;
const SERVICE_BUDGET_BITS: u8 = 13;
const SESSION_BUDGET: u64 = 23;
const REQUEST_ENDPOINT: u64 = 16;
const REPLY_ENDPOINT: u64 = 17;
const PROGRAM_BUDGET: u64 = 20;
const PROGRAM_BUDGET_BITS: u8 = 21;
const PROGRAM_BUDGET_HALVES: [u64; 2] = [21, 22];
const EXIT_CHANNELS: u8 = (1 << console::REQUEST) | (1 << console::REPLY);
const GREETING: &[u8] = b"Hello from ring 3, rootsrv alive.\n";
const _: () = assert!(GREETING.len() <= FRAME_BYTES);

#[no_mangle]
pub extern "C" fn _start() -> ! {
    runtime_init(main)
}

fn write_line(text: &str) {
    debug_print(format_args!("{text}\n"));
}

fn greet_via_console() -> Result<(), ErrorCode> {
    #[cfg(feature = "qemu-ipc-badge-test")]
    check_ipc_badges()?;
    let ungranted = u64::MAX;
    let mut request = IpcMessage::default();
    let payload_len = (GREETING.len() as u16).to_le_bytes();
    request.label = console::WRITE_SHARED;
    request.length = payload_len.len() as u16;
    request.data[..payload_len.len()].copy_from_slice(&payload_len);
    request.cap_count = 3;
    request.caps[0] = CapTransferSlot {
        cptr: ROOTSRV_CONSOLE_NOTIFICATION,
        rights: CapRights::WRITE,
        badge: 0,
    };
    request.caps[1] = CapTransferSlot {
        cptr: ROOTSRV_CONSOLE_FRAME,
        rights: CapRights::READ,
        badge: 0,
    };
    request.caps[2] = CapTransferSlot {
        cptr: CONSOLE_BUDGET,
        rights: CapRights::WRITE,
        badge: 0,
    };

    let mut reply = IpcMessage::default();
    assert_eq!(
        ruzt_ipc::send(ungranted, &request),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        ruzt_ipc::recv(ungranted, &mut reply),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        ruzt_ipc::recv(ROOTSRV_CONSOLE_REQUEST, &mut reply),
        Err(ErrorCode::CapRightsViolation)
    );
    assert_eq!(
        ruzt_ipc::send(ROOTSRV_CONSOLE_REPLY, &request),
        Err(ErrorCode::CapRightsViolation)
    );

    let stack_page = (&raw const reply as u64) & !(FRAME_BYTES as u64 - 1);
    assert_eq!(
        ruzt_ipc::map_frame(ROOTSRV_CONSOLE_FRAME, stack_page, true),
        Err(ErrorCode::MappingExists)
    );
    ruzt_ipc::map_frame(ROOTSRV_CONSOLE_FRAME, CONSOLE_BUFFER, true)?;
    // SAFETY: The writable mapping is live and large enough for this payload.
    // The peer has not received a grant yet, and we never create a reference
    // into the shared page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            GREETING.as_ptr(),
            CONSOLE_BUFFER as *mut u8,
            GREETING.len(),
        );
    }

    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let signal = ruzt_ipc::wait_any(&[ROOTSRV_CONSOLE_NOTIFICATION, ROOTSRV_CONSOLE_REPLY])?;
    if signal.kind == WAIT_ENDPOINT_CLOSED {
        return Err(ErrorCode::NotFound);
    }
    assert_eq!((signal.index, signal.kind), (0, WAIT_NOTIFICATION));
    let response = ruzt_ipc::wait_any(&[ROOTSRV_CONSOLE_REPLY, ROOTSRV_CONSOLE_NOTIFICATION])?;
    if response.kind == WAIT_ENDPOINT_CLOSED {
        return Err(ErrorCode::NotFound);
    }
    assert_eq!((response.index, response.kind), (0, WAIT_MESSAGE));
    reply = response.message;
    assert_eq!(reply.label, console::WRITTEN);
    assert_eq!(reply.length, 0);
    write_line("rootsrv: console write acknowledged over IPC");
    write_line("rootsrv: wait selected both console notification and reply");
    write_line("rootsrv: console endpoint rights verified");

    #[cfg(feature = "qemu-notification-test")]
    {
        assert_eq!(
            ruzt_ipc::wait_any_until(&[ROOTSRV_CONSOLE_NOTIFICATION], 0),
            Err(ErrorCode::TimedOut)
        );
        ruzt_ipc::send(
            ROOTSRV_CONSOLE_REQUEST,
            &IpcMessage {
                label: console::CHECK_BLOCKING_NOTIFICATION,
                ..IpcMessage::default()
            },
        )?;
        ruzt_ipc::wait(ROOTSRV_CONSOLE_NOTIFICATION)?;
        ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut reply)?;
        assert_eq!(reply.label, console::BLOCKING_NOTIFICATION_CHECKED);
        assert_eq!(
            ruzt_ipc::wait_any_until(&[ROOTSRV_CONSOLE_NOTIFICATION], 0),
            Err(ErrorCode::TimedOut)
        );
        write_line("rootsrv: blocked notification waiter resumed once with no pending duplicate");
    }

    ruzt_ipc::revoke(ROOTSRV_CONSOLE_NOTIFICATION)?;
    ruzt_ipc::revoke(ROOTSRV_CONSOLE_FRAME)?;
    ruzt_ipc::revoke(CONSOLE_BUDGET)?;
    let mut request = IpcMessage {
        label: console::CHECK_REVOCATION,
        cap_count: 1,
        ..IpcMessage::default()
    };
    request.caps[0] = CapTransferSlot {
        cptr: ROOTSRV_CONSOLE_FRAME,
        rights: CapRights::READ,
        badge: 0,
    };
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    #[cfg(feature = "qemu-fp-peer-test")]
    qemu_fp_peer::receive(&mut reply)?;
    #[cfg(not(feature = "qemu-fp-peer-test"))]
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut reply)?;
    assert_eq!(reply.label, console::REVOKED);
    #[cfg(feature = "qemu-fp-peer-test")]
    write_line("rootsrv: preserved its own x87 and XMM15 across the console IPC");
    write_line("rootsrv: notification transferred and revoked across capability spaces");
    write_line("rootsrv: shared frame mapped read-only by console and unmapped on revocation");
    write_line("rootsrv: console allocation and mapping revoked through its Untyped budget");
    Ok(())
}

fn check_revocation() {
    const CHILD: u64 = 5;
    const GRANDCHILD: u64 = 6;
    const MOVED: u64 = 7;
    let source = ROOTSRV_CONSOLE_REQUEST;
    let rights = CapRights::WRITE.union(CapRights::GRANT);
    ruzt_ipc::mint(source, CHILD, rights, 0).expect("derive console capability");
    ruzt_ipc::mint(CHILD, GRANDCHILD, CapRights::WRITE, 0).expect("derive attenuated capability");
    ruzt_ipc::move_cap(GRANDCHILD, MOVED).expect("move derived capability");
    ruzt_ipc::delete(CHILD).expect("delete intermediate capability");
    ruzt_ipc::revoke(source).expect("revoke console descendants");
    assert_eq!(
        ruzt_ipc::send(MOVED, &IpcMessage::default()),
        Err(ErrorCode::InvalidCap)
    );
    write_line("rootsrv: moved capability revoked transitively");
}

fn create_console_objects() {
    const COPY: u64 = 5;
    const PROBE: u64 = 6;
    let budget = LOCAL_BUDGET;
    assert_eq!(
        ruzt_ipc::retype(budget, ROOTSRV_CONSOLE_REQUEST, RetypeKind::Frame),
        Err(ErrorCode::SlotOccupied)
    );
    ruzt_ipc::mint(budget, COPY, CapRights::empty(), 0).expect("copy budget without write rights");
    assert_eq!(
        ruzt_ipc::retype(COPY, PROBE, RetypeKind::Frame),
        Err(ErrorCode::CapRightsViolation)
    );
    ruzt_ipc::delete(COPY).expect("delete attenuated budget copy");

    ruzt_ipc::mint(budget, COPY, CapRights::WRITE, 0).expect("copy writable budget");
    ruzt_ipc::retype(budget, ROOTSRV_CONSOLE_FRAME, RetypeKind::Frame)
        .expect("create console frame");
    ruzt_ipc::retype(COPY, ROOTSRV_CONSOLE_NOTIFICATION, RetypeKind::Notification)
        .expect("create console notification");
    assert_eq!(
        ruzt_ipc::retype(budget, PROBE, RetypeKind::Endpoint),
        Err(ErrorCode::NoMemory)
    );
    ruzt_ipc::delete(COPY).expect("delete writable budget copy");
}

#[cfg(feature = "qemu-ipc-badge-test")]
fn check_ipc_badges() -> Result<(), ErrorCode> {
    const PARENT: u64 = 5;
    const COPY: u64 = 6;
    const MOVED: u64 = 7;
    let rights = CapRights::WRITE.union(CapRights::GRANT);
    ruzt_ipc::mint(ROOTSRV_CONSOLE_REQUEST, PARENT, rights, 0x44)?;
    assert_eq!(
        ruzt_ipc::mint(PARENT, COPY, CapRights::WRITE, 0x55),
        Err(ErrorCode::CapRightsViolation)
    );
    ruzt_ipc::mint(PARENT, COPY, CapRights::WRITE, 0x44)?;
    ruzt_ipc::move_cap(COPY, MOVED)?;
    // The server's receive capability has a different badge (0x77). The
    // caller-controlled field must never substitute for the invoked badge.
    for (endpoint, expected) in [(ROOTSRV_CONSOLE_REQUEST, 0), (PARENT, 0x44), (MOVED, 0x44)] {
        let request = IpcMessage {
            label: console::CHECK_BADGE,
            sender_badge: u64::MAX,
            ..IpcMessage::default()
        };
        ruzt_ipc::send(endpoint, &request)?;
        let mut reply = IpcMessage::default();
        ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut reply)?;
        assert_eq!(
            (reply.label, reply.length, reply.cap_count),
            (console::BADGE_CHECKED, 8, 0)
        );
        assert_eq!(
            u64::from_le_bytes(reply.data[..8].try_into().unwrap()),
            expected
        );
        // The console deliberately supplies a forged field in the reply.
        assert_eq!(reply.sender_badge, 0);
    }
    ruzt_ipc::revoke(PARENT)?;
    assert_eq!(
        ruzt_ipc::send(MOVED, &IpcMessage::default()),
        Err(ErrorCode::InvalidCap)
    );
    ruzt_ipc::delete(PARENT)?;
    write_line("rootsrv: IPC authenticated sender badges and rejected forged identity");
    Ok(())
}

fn reclaim_console_objects() {
    let budget = LOCAL_BUDGET;
    let frame = ROOTSRV_CONSOLE_FRAME;
    let notification = ROOTSRV_CONSOLE_NOTIFICATION;
    ruzt_ipc::revoke(budget).expect("revoke all console objects");
    assert_eq!(ruzt_ipc::signal(notification), Err(ErrorCode::InvalidCap));
    assert_eq!(
        ruzt_ipc::map_frame(frame, CONSOLE_BUFFER, false),
        Err(ErrorCode::InvalidCap)
    );

    ruzt_ipc::retype(budget, frame, RetypeKind::Frame).expect("reuse released Untyped page");
    ruzt_ipc::retype(budget, notification, RetypeKind::Endpoint)
        .expect("reuse the second Untyped page while the frame is live");
    ruzt_ipc::map_frame(frame, CONSOLE_BUFFER, false).expect("reuse released frame address");
    for offset in 0..FRAME_BYTES {
        // SAFETY: The replacement frame is mapped for reading and is private
        // until it is released below. No references into the page escape.
        let byte = unsafe { ((CONSOLE_BUFFER as usize + offset) as *const u8).read_volatile() };
        assert_eq!(byte, 0);
    }
    ruzt_ipc::delete(frame).expect("release replacement frame");
    ruzt_ipc::delete(notification).expect("release retyped endpoint");
    write_line("rootsrv: Untyped budget enforced and reclaimed after revocation");
}

fn start_console() {
    for slot in [REQUEST_ENDPOINT, REPLY_ENDPOINT] {
        ruzt_ipc::retype(ROOTSRV_UNTYPED, slot, RetypeKind::Endpoint)
            .expect("create fresh console endpoint");
    }
    ruzt_ipc::mint(
        REQUEST_ENDPOINT,
        ROOTSRV_CONSOLE_REQUEST,
        CapRights::WRITE.union(CapRights::GRANT),
        0,
    )
    .expect("grant the root server console send authority");
    ruzt_ipc::mint(REPLY_ENDPOINT, ROOTSRV_CONSOLE_REPLY, CapRights::READ, 0)
        .expect("grant the root server console receive authority");

    let launch = IpcMessage {
        cap_count: 4,
        caps: [
            CapTransferSlot {
                cptr: REQUEST_ENDPOINT,
                rights: CapRights::READ,
                badge: if cfg!(feature = "qemu-ipc-badge-test") {
                    0x77
                } else {
                    0
                },
            },
            CapTransferSlot {
                cptr: REPLY_ENDPOINT,
                rights: CapRights::WRITE,
                badge: 0,
            },
            CapTransferSlot {
                cptr: ROOTSRV_UART_DATA,
                rights: CapRights::WRITE,
                badge: 0,
            },
            CapTransferSlot {
                cptr: ROOTSRV_UART_STATUS,
                rights: CapRights::READ,
                badge: 0,
            },
        ],
        ..IpcMessage::default()
    };
    assert_eq!(
        ruzt_ipc::spawn_program(
            ROOTSRV_UART_DATA,
            ROOTSRV_CONSOLE_PROCESS,
            &launch,
            EXIT_CHANNELS,
            PROGRAM_BUDGET,
        ),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        ruzt_ipc::spawn_program(
            ROOTSRV_CONSOLE_PROGRAM,
            ROOTSRV_CONSOLE_REQUEST,
            &launch,
            EXIT_CHANNELS,
            PROGRAM_BUDGET,
        ),
        Err(ErrorCode::SlotOccupied)
    );
    assert_eq!(
        ruzt_ipc::spawn_program(
            ROOTSRV_CONSOLE_PROGRAM,
            ROOTSRV_CONSOLE_PROCESS,
            &launch,
            EXIT_CHANNELS | (1 << console::UART_DATA),
            PROGRAM_BUDGET,
        ),
        Err(ErrorCode::BadMessage)
    );
    assert_eq!(
        ruzt_ipc::spawn_program(
            ROOTSRV_CONSOLE_PROGRAM,
            ROOTSRV_CONSOLE_PROCESS,
            &launch,
            EXIT_CHANNELS,
            SESSION_BUDGET,
        ),
        Err(ErrorCode::NoMemory)
    );
    assert_eq!(
        ruzt_ipc::poll_process(ROOTSRV_CONSOLE_PROCESS),
        Err(ErrorCode::InvalidCap)
    );
    ruzt_ipc::spawn_program(
        ROOTSRV_CONSOLE_PROGRAM,
        ROOTSRV_CONSOLE_PROCESS,
        &launch,
        EXIT_CHANNELS,
        PROGRAM_BUDGET,
    )
    .expect("launch console with explicitly granted capabilities");
}

fn confirm_console_ready() -> Result<(), ErrorCode> {
    let request = IpcMessage {
        label: console::WRITE,
        ..IpcMessage::default()
    };
    let mut reply = IpcMessage::default();
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut reply)?;
    if reply.label != console::WRITTEN {
        return Err(ErrorCode::BadMessage);
    }
    Ok(())
}

#[cfg(feature = "qemu-boot-programs-test")]
fn check_boot_programs() {
    let catalog = ruzt_abi::ROOTSRV_BOOT_PROGRAMS;
    let temporary_program = 62;
    assert_eq!(
        ruzt_ipc::open_boot_program(u64::MAX, "consoled", temporary_program),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        ruzt_ipc::open_boot_program(catalog, "../consoled", temporary_program),
        Err(ErrorCode::BadMessage)
    );
    assert_eq!(
        ruzt_ipc::open_boot_program(catalog, "missing-program", temporary_program),
        Err(ErrorCode::NotFound)
    );
    assert_eq!(
        ruzt_ipc::open_boot_program(catalog, "consoled", ROOTSRV_CONSOLE_PROGRAM),
        Err(ErrorCode::SlotOccupied)
    );
    ruzt_ipc::open_boot_program(catalog, "consoled", temporary_program)
        .expect("open console from boot catalog");
    ruzt_ipc::revoke(catalog).expect("revoke boot program derivations");
    assert_eq!(
        ruzt_ipc::mint(temporary_program, 61, CapRights::WRITE, 0),
        Err(ErrorCode::InvalidCap)
    );
    write_line("rootsrv: boot program catalog issued and revoked executable authority");
}

fn run_console() -> bool {
    ruzt_ipc::delete(ROOTSRV_CONSOLE_PROGRAM).expect("replace bootstrap console program");
    ruzt_ipc::open_boot_program(
        ruzt_abi::ROOTSRV_BOOT_PROGRAMS,
        "consoled",
        ROOTSRV_CONSOLE_PROGRAM,
    )
    .expect("resolve launch program from boot archive");
    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, PROGRAM_BUDGET, PROGRAM_BUDGET_BITS)
        .expect("reserve console address-space memory");
    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, SESSION_BUDGET, SERVICE_BUDGET_BITS + 1)
        .expect("reserve console session memory");
    for attempt in 0..2 {
        start_console();
        let ready = confirm_console_ready();
        if ready.is_ok() {
            if ruzt_driver_sdk::read_port_u8(ROOTSRV_UART_IRQ_ENABLE).is_ok() {
                check_console_irq().expect("delegate and reclaim the console UART IRQ");
            }
            check_pci_mmio().expect("verify firmware-assigned PCI memory");
            #[cfg(feature = "qemu-pci-intx-test")]
            check_pci_msix().expect("delegate MSI-X interrupts");
            assert_eq!(
                ruzt_ipc::split_untyped(
                    PROGRAM_BUDGET,
                    PROGRAM_BUDGET_HALVES[0],
                    PROGRAM_BUDGET_BITS - 1
                ),
                Err(ErrorCode::NoMemory)
            );
        }
        if attempt != 0 && ready.is_ok() {
            write_line("rootsrv: restarted console acknowledged IPC");
        }
        check_revocation();
        split_service_budgets();
        create_console_objects();
        let result = ready.and_then(|()| match ruzt_ipc::poll_process(ROOTSRV_CONSOLE_PROCESS) {
            Ok(_) => Err(ErrorCode::NotFound),
            Err(ErrorCode::WouldBlock) => greet_via_console(),
            Err(error) => Err(error),
        });
        reclaim_console_objects();
        ruzt_ipc::revoke(SESSION_BUDGET).expect("reclaim delegated budgets");
        split_service_budgets();
        ruzt_ipc::delete(LOCAL_BUDGET).expect("release the reclaimed local budget");
        ruzt_ipc::delete(CONSOLE_BUDGET).expect("release the reclaimed console budget");
        write_line("rootsrv: both delegated budgets reclaimed");

        match result {
            Ok(()) => return true,
            Err(ErrorCode::NotFound) => write_line("rootsrv: console disconnected"),
            Err(error) => panic!("console IPC failed: {error:?}"),
        }
        let event = ruzt_ipc::wait_any(&[ROOTSRV_CONSOLE_PROCESS])
            .expect("wait for the console to be reaped");
        assert_eq!((event.index, event.kind), (0, WAIT_PROCESS_EXITED));
        let status = ruzt_ipc::poll_process(ROOTSRV_CONSOLE_PROCESS)
            .expect("read console status after the process event");
        let reason = match status.kind {
            PROCESS_EXITED => "exit status",
            PROCESS_FAULTED => "fault vector",
            _ => panic!("unknown console termination kind"),
        };
        debug_print(format_args!(
            "rootsrv: reaped console reported {reason} {}\n",
            status.code
        ));
        verify_program_budget_reclaimed();

        for slot in [REQUEST_ENDPOINT, REPLY_ENDPOINT] {
            ruzt_ipc::revoke(slot).expect("revoke the old console channel");
            ruzt_ipc::delete(slot).expect("release the old console endpoint");
        }
        ruzt_ipc::delete(ROOTSRV_CONSOLE_PROCESS).expect("release old console status");
        if status.kind == PROCESS_EXITED && status.code == 0 {
            return false;
        }
        if attempt == 0 {
            write_line("rootsrv: restarting console with fresh endpoints");
        }
    }
    false
}

fn check_console_irq() -> Result<(), ErrorCode> {
    const UART_CAP: u64 = 31;
    const VACANT: u64 = 24;
    const COM1_LINE: u32 = 4;
    let read_write = CapRights::READ.union(CapRights::WRITE);
    assert_eq!(
        ruzt_driver_sdk::claim_irq(ROOTSRV_UNTYPED, VACANT, COM1_LINE),
        Err(ErrorCode::InvalidCap)
    );
    ruzt_driver_sdk::claim_irq(ROOTSRV_IRQ_CONTROL, UART_CAP, COM1_LINE)?;
    assert_eq!(
        ruzt_driver_sdk::claim_irq(ROOTSRV_IRQ_CONTROL, VACANT, COM1_LINE),
        Err(ErrorCode::SlotOccupied)
    );

    let mut request = IpcMessage {
        label: console::CHECK_IRQ,
        cap_count: 3,
        ..IpcMessage::default()
    };
    for (cap, (cptr, rights)) in request.caps.iter_mut().zip([
        (UART_CAP, read_write),
        (ROOTSRV_UART_IRQ_ENABLE, read_write),
        (ROOTSRV_UART_IRQ_IDENTIFY, CapRights::READ),
    ]) {
        *cap = CapTransferSlot {
            cptr,
            rights,
            badge: 0,
        };
    }
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let mut response = IpcMessage::default();
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    if response.label != console::IRQ_CHECKED {
        return Err(ErrorCode::BadMessage);
    }
    assert_eq!(
        ruzt_driver_sdk::bind_irq(UART_CAP),
        Err(ErrorCode::SlotOccupied)
    );
    assert_eq!(
        ruzt_driver_sdk::acknowledge_irq(UART_CAP),
        Err(ErrorCode::InvalidCap)
    );
    ruzt_ipc::revoke(UART_CAP)?;
    ruzt_driver_sdk::bind_irq(UART_CAP)?;
    ruzt_ipc::delete(UART_CAP)?;
    ruzt_driver_sdk::claim_irq(ROOTSRV_IRQ_CONTROL, VACANT, COM1_LINE)?;
    ruzt_driver_sdk::bind_irq(VACANT)?;
    ruzt_driver_sdk::unbind_irq(VACANT)?;
    ruzt_ipc::delete(VACANT)?;
    write_line("rootsrv: delegated UART IRQ delivered, re-armed and reclaimed");
    Ok(())
}

fn check_pci_mmio() -> Result<(), ErrorCode> {
    use ruzt_driver_sdk::{claim_pci_device, map_mmio, open_pci_bar, read_pci_config, unmap_mmio};
    const EDU_ID: u32 = 0x11e8_1234;
    const DEVICE: u64 = 33;
    const BAR: u64 = 34;
    const SPARE: u64 = 35;
    const WINDOW: u64 = 0x5200_0000;
    let Some(address) = pci_service::find(EDU_ID)? else {
        return Ok(());
    };
    assert_eq!(read_pci_config(ROOTSRV_PCI_CONTROL, address, 0)?, EDU_ID);
    assert_eq!(
        read_pci_config(ROOTSRV_UNTYPED, address, 0),
        Err(ErrorCode::InvalidCap)
    );
    let firmware_master = read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & PCI_BUS_MASTER;
    match claim_pci_device(ROOTSRV_PCI_CONTROL, DEVICE, address) {
        Ok(()) => {
            assert_eq!(
                read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & PCI_BUS_MASTER,
                0
            );
            if firmware_master != 0 {
                write_line("rootsrv: cleared firmware-enabled PCI bus mastering before delegation");
            }
        }
        Err(ErrorCode::NotFound) if firmware_master != 0 => {
            assert_eq!(
                read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & PCI_BUS_MASTER,
                firmware_master
            );
            assert_eq!(
                open_pci_bar(DEVICE, BAR, 0, 0, 1),
                Err(ErrorCode::InvalidCap)
            );
            write_line("rootsrv: refused to delegate a firmware-enabled PCI bus master");
            return Ok(());
        }
        Err(error) => return Err(error),
    }
    assert_eq!(
        claim_pci_device(ROOTSRV_PCI_CONTROL, SPARE, address),
        Err(ErrorCode::SlotOccupied)
    );
    assert_eq!(
        open_pci_bar(DEVICE, BAR, 0, 255, 2),
        Err(ErrorCode::BadMessage)
    );
    open_pci_bar(DEVICE, BAR, 0, 0, 2)?;

    let second_page = WINDOW + FRAME_BYTES as u64;
    ruzt_ipc::map_anonymous(PROCESS_ADDRESS_SPACE, second_page, 1, true)?;
    assert_eq!(map_mmio(BAR, WINDOW, true), Err(ErrorCode::MappingExists));
    ruzt_ipc::map_anonymous(PROCESS_ADDRESS_SPACE, WINDOW, 1, true)?;
    ruzt_ipc::unmap_anonymous(PROCESS_ADDRESS_SPACE, WINDOW, 2)?;
    let registers = map_mmio(BAR, WINDOW, true)?;
    // SAFETY: The EDU identity confirmed the device and BAR0 maps its registers.
    // Register 4 accepts a dword and returns its bitwise inversion on read.
    unsafe {
        assert_eq!(registers.read_u32(0)? & 0xffff, 0x00ed);
        registers.write_u32(4, 0x1234_5678)?;
        assert_eq!(registers.read_u32(4)?, !0x1234_5678);
    }
    // SAFETY: Asking the kernel to validate this mapped range as an output
    // buffer is intentional. MonotonicTime rejects device pages before writing.
    let status = unsafe {
        ruzt_runtime::syscall::syscall(
            ruzt_abi::SyscallNumber::MonotonicTime,
            WINDOW,
            0,
            0,
            0,
            0,
            0,
        )
    };
    assert_eq!(ErrorCode::from_u64(status), Err(ErrorCode::BadMessage));
    unmap_mmio(BAR)?;
    let mut request = IpcMessage {
        label: console::CHECK_MMIO,
        cap_count: 1,
        ..IpcMessage::default()
    };
    request.caps[0] = CapTransferSlot {
        cptr: BAR,
        rights: CapRights::READ,
        badge: 0,
    };
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let mut response = IpcMessage::default();
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    assert_eq!(response.label, console::MMIO_CHECKED);

    ruzt_ipc::revoke(DEVICE)?;
    assert_eq!(map_mmio(BAR, WINDOW, false), Err(ErrorCode::InvalidCap));
    let request = IpcMessage {
        label: console::CHECK_MMIO_REVOKED,
        ..IpcMessage::default()
    };
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    assert_eq!(response.label, console::MMIO_CHECKED);
    open_pci_bar(DEVICE, BAR, 0, 0, 1)?;
    #[cfg(feature = "qemu-pci-intx-test")]
    check_pci_irq(BAR, address)?;
    check_pci_dma(DEVICE, BAR, address)?;
    #[cfg(feature = "qemu-pci-intx-test")]
    {
        check_pci_msi(DEVICE, BAR, address)?;
        open_pci_bar(DEVICE, BAR, 0, 0, 1)?;
    }
    ruzt_ipc::delete(BAR)?;
    ruzt_ipc::delete(DEVICE)?;
    claim_pci_device(ROOTSRV_PCI_CONTROL, SPARE, address)?;
    ruzt_ipc::delete(SPARE)?;
    write_line("rootsrv: PCI BAR mapped, delegated read-only, revoked and reclaimed");
    Ok(())
}

const PCI_BUS_MASTER: u32 = 1 << 2;

#[cfg(feature = "qemu-pci-intx-test")]
fn check_pci_irq(bar: u64, address: PciAddress) -> Result<(), ErrorCode> {
    use ruzt_driver_sdk::{bind_irq, claim_gsi, read_pci_config, unbind_irq};
    use ruzt_driver_sdk::{IRQ_ACTIVE_LOW, IRQ_LEVEL_TRIGGERED};

    // QEMU Q35 at 00:03.0 routes INTA through PIRQ H to GSI 23.
    const GSI: u32 = 23;
    const FLAGS: u64 = IRQ_ACTIVE_LOW | IRQ_LEVEL_TRIGGERED;
    const IRQ: u64 = 39;
    const SPARE: u64 = 40;
    assert_eq!(address, PciAddress::new(0, 3, 0).unwrap());
    assert_eq!(
        (read_pci_config(ROOTSRV_PCI_CONTROL, address, 0x3c)? >> 8) & 0xff,
        1
    );
    assert_eq!(
        claim_gsi(ROOTSRV_UNTYPED, IRQ, GSI, FLAGS),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        claim_gsi(ROOTSRV_IRQ_CONTROL, IRQ, 4, FLAGS),
        Err(ErrorCode::BadMessage)
    );
    assert_eq!(
        claim_gsi(ROOTSRV_IRQ_CONTROL, IRQ, GSI, FLAGS | 4),
        Err(ErrorCode::BadMessage)
    );
    assert_eq!(
        claim_gsi(ROOTSRV_IRQ_CONTROL, IRQ, u32::MAX, FLAGS),
        Err(ErrorCode::NotFound)
    );
    claim_gsi(ROOTSRV_IRQ_CONTROL, IRQ, GSI, FLAGS)?;
    assert_eq!(
        claim_gsi(ROOTSRV_IRQ_CONTROL, SPARE, GSI, FLAGS),
        Err(ErrorCode::SlotOccupied)
    );
    exercise_pci_irq(IRQ, bar, false)?;
    assert_eq!(bind_irq(IRQ), Err(ErrorCode::SlotOccupied));
    ruzt_ipc::revoke(IRQ)?;
    check_pci_irq_revoked()?;
    assert_eq!(
        claim_gsi(ROOTSRV_IRQ_CONTROL, SPARE, GSI, FLAGS),
        Err(ErrorCode::SlotOccupied)
    );
    bind_irq(IRQ)?;
    ruzt_ipc::delete(IRQ)?;
    claim_gsi(ROOTSRV_IRQ_CONTROL, SPARE, GSI, FLAGS)?;
    bind_irq(SPARE)?;
    unbind_irq(SPARE)?;
    ruzt_ipc::delete(SPARE)?;
    write_line("rootsrv: PCI INTx delivered, re-armed, revoked and reclaimed");
    Ok(())
}

#[cfg(feature = "qemu-pci-intx-test")]
fn check_pci_msi(device: u64, bar: u64, address: PciAddress) -> Result<(), ErrorCode> {
    use ruzt_driver_sdk::{
        allocate_dma_buffer, bind_dma, bind_irq, claim_msi, read_pci_config, unbind_dma, DMA_READ,
    };
    const BUFFER: u64 = 37;
    const IRQ: u64 = 39;
    const SPARE: u64 = 40;
    const INTX_DISABLE: u32 = 1 << 10;

    // QEMU sends MSI through the endpoint's bus-master address space.
    allocate_dma_buffer(ROOTSRV_UNTYPED, BUFFER, 12)?;
    bind_dma(device, BUFFER, DMA_READ)?;
    let intx = read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & INTX_DISABLE;
    assert_eq!(
        claim_msi(ROOTSRV_IRQ_CONTROL, IRQ),
        Err(ErrorCode::InvalidCap)
    );
    ruzt_ipc::mint(device, SPARE, CapRights::READ, 0)?;
    assert_eq!(claim_msi(SPARE, IRQ), Err(ErrorCode::CapRightsViolation));
    ruzt_ipc::delete(SPARE)?;

    claim_msi(device, IRQ)?;
    exercise_pci_irq(IRQ, bar, true)?;
    assert_eq!(bind_irq(IRQ), Err(ErrorCode::SlotOccupied));
    assert_eq!(claim_msi(device, SPARE), Err(ErrorCode::SlotOccupied));
    assert_eq!(
        read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & INTX_DISABLE,
        INTX_DISABLE
    );
    ruzt_ipc::revoke(IRQ)?;
    check_pci_irq_revoked()?;
    bind_irq(IRQ)?;
    ruzt_ipc::delete(IRQ)?;
    assert_eq!(
        read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & INTX_DISABLE,
        intx
    );

    claim_msi(device, SPARE)?;
    exercise_pci_irq(SPARE, bar, true)?;
    ruzt_ipc::revoke(device)?;
    assert_eq!(bind_irq(SPARE), Err(ErrorCode::InvalidCap));
    check_pci_irq_revoked()?;
    assert_eq!(
        read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & INTX_DISABLE,
        intx
    );
    unbind_dma(device)?;
    ruzt_ipc::delete(BUFFER)?;
    write_line("rootsrv: PCI MSI delivered, coalesced, revoked and reclaimed");
    Ok(())
}

#[cfg(feature = "qemu-pci-intx-test")]
fn exercise_pci_irq(irq: u64, bar: u64, message: bool) -> Result<(), ErrorCode> {
    let mut request = IpcMessage {
        label: console::CHECK_PCI_IRQ,
        cap_count: 2,
        ..IpcMessage::default()
    };
    if message {
        request.length = 1;
        request.data[0] = 1;
    }
    let rights = CapRights::READ.union(CapRights::WRITE);
    for (slot, cptr) in request.caps.iter_mut().zip([irq, bar]) {
        *slot = CapTransferSlot {
            cptr,
            rights,
            badge: 0,
        };
    }
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let mut response = IpcMessage::default();
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    assert_eq!(response.label, console::PCI_IRQ_CHECKED);
    Ok(())
}

#[cfg(feature = "qemu-pci-intx-test")]
fn check_pci_irq_revoked() -> Result<(), ErrorCode> {
    let request = IpcMessage {
        label: console::CHECK_PCI_IRQ_REVOKED,
        ..IpcMessage::default()
    };
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let mut response = IpcMessage::default();
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    assert_eq!(response.label, console::PCI_IRQ_CHECKED);
    Ok(())
}

#[cfg(feature = "qemu-pci-intx-test")]
fn check_pci_msix() -> Result<(), ErrorCode> {
    use ruzt_driver_sdk::{
        allocate_dma_buffer, bind_dma, bind_irq, claim_msi, claim_msix, claim_pci_device,
        open_pci_bar, read_pci_config, unbind_dma, DMA_READ,
    };
    const IVSHMEM: u32 = 0x1110_1af4;
    const DEVICE: u64 = 41;
    const BUFFER: u64 = 42;
    const IRQ0: u64 = 43;
    const IRQ1: u64 = 44;
    const SPARE: u64 = 45;
    const ENABLE: u32 = 1 << 31;
    let address = PciAddress::new(0, 4, 0).unwrap();
    let read = |offset| read_pci_config(ROOTSRV_PCI_CONTROL, address, offset);
    if read(0)? != IVSHMEM {
        return Ok(());
    }
    claim_pci_device(ROOTSRV_PCI_CONTROL, DEVICE, address)?;
    assert_eq!(
        open_pci_bar(DEVICE, SPARE, 1, 0, 1),
        Err(ErrorCode::CapRightsViolation)
    );
    open_pci_bar(DEVICE, SPARE, 2, 0, 1)?;
    ruzt_ipc::delete(SPARE)?;
    allocate_dma_buffer(ROOTSRV_UNTYPED, BUFFER, 12)?;
    bind_dma(DEVICE, BUFFER, DMA_READ)?;
    let capability = read(0x34)? as u8;
    assert_eq!(read(capability)? as u8, 0x11);
    assert_eq!(claim_msix(DEVICE, SPARE, 2), Err(ErrorCode::BadMessage));
    claim_msix(DEVICE, IRQ0, 0)?;
    claim_msix(DEVICE, IRQ1, 1)?;
    assert_eq!(claim_msix(DEVICE, SPARE, 1), Err(ErrorCode::SlotOccupied));
    assert_eq!(claim_msi(DEVICE, SPARE), Err(ErrorCode::SlotOccupied));

    let mut request = IpcMessage {
        label: console::CHECK_PCI_MSIX,
        cap_count: 2,
        ..IpcMessage::default()
    };
    let rights = CapRights::READ.union(CapRights::WRITE);
    for (slot, cptr) in request.caps.iter_mut().zip([IRQ0, IRQ1]) {
        *slot = CapTransferSlot {
            cptr,
            rights,
            badge: 0,
        };
    }
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let mut response = IpcMessage::default();
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    assert_eq!(response.label, console::PCI_IRQ_CHECKED);
    ruzt_ipc::revoke(IRQ0)?;
    ruzt_ipc::delete(IRQ0)?;
    assert_eq!(read(capability)? & ENABLE, ENABLE);
    assert_eq!(bind_irq(IRQ1), Err(ErrorCode::SlotOccupied));
    claim_msix(DEVICE, SPARE, 0)?;
    ruzt_ipc::revoke(DEVICE)?;
    assert_eq!(read(capability)? & ENABLE, 0);
    assert_eq!(bind_irq(SPARE), Err(ErrorCode::InvalidCap));
    let request = IpcMessage {
        label: console::CHECK_PCI_MSIX_REVOKED,
        ..IpcMessage::default()
    };
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    assert_eq!(response.label, console::PCI_IRQ_CHECKED);
    unbind_dma(DEVICE)?;
    ruzt_ipc::delete(BUFFER)?;
    ruzt_ipc::delete(DEVICE)?;
    claim_pci_device(ROOTSRV_PCI_CONTROL, SPARE, address)?;
    ruzt_ipc::delete(SPARE)?;
    write_line("rootsrv: MSI-X table protected and both vectors reclaimed");
    Ok(())
}

fn check_pci_dma(device: u64, bar: u64, address: PciAddress) -> Result<(), ErrorCode> {
    use ruzt_driver_sdk::{
        allocate_dma_buffer, bind_dma, map_dma_buffer, read_device_config, read_pci_config,
        unmap_dma_buffer, DMA_WRITE,
    };
    const BUDGET: u64 = 36;
    const BUFFER: u64 = 37;
    const SPARE: u64 = 38;
    const BUFFER_BITS: u8 = 13;
    const WINDOW: u64 = 0x5400_0000;
    let shared = CapRights::READ.union(CapRights::WRITE);

    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, BUDGET, BUFFER_BITS)?;
    assert_eq!(
        allocate_dma_buffer(BUDGET, BUFFER, 11),
        Err(ErrorCode::BadMessage)
    );
    allocate_dma_buffer(BUDGET, BUFFER, BUFFER_BITS)?;
    ruzt_ipc::mint(device, SPARE, CapRights::READ, 0)?;
    assert_eq!(
        read_device_config(SPARE, 0)?,
        read_pci_config(ROOTSRV_PCI_CONTROL, address, 0)?
    );
    assert_eq!(
        bind_dma(SPARE, BUFFER, DMA_WRITE),
        Err(ErrorCode::CapRightsViolation)
    );
    ruzt_ipc::delete(SPARE)?;
    assert_eq!(
        ruzt_ipc::retype(BUDGET, SPARE, RetypeKind::Frame),
        Err(ErrorCode::NoMemory)
    );
    ruzt_ipc::mint(BUFFER, SPARE, CapRights::READ, 0)?;
    assert_eq!(
        bind_dma(device, SPARE, DMA_WRITE),
        Err(ErrorCode::CapRightsViolation)
    );
    ruzt_ipc::delete(SPARE)?;

    let mut request = IpcMessage {
        label: console::CHECK_DMA,
        cap_count: 3,
        ..IpcMessage::default()
    };
    for (slot, cptr) in request.caps.iter_mut().zip([device, BUFFER, bar]) {
        *slot = CapTransferSlot {
            cptr,
            rights: shared,
            badge: 0,
        };
    }
    ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
    let mut response = IpcMessage::default();
    ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
    let transferred = match response.label {
        console::DMA_CHECKED => {
            assert_eq!(
                read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & PCI_BUS_MASTER,
                PCI_BUS_MASTER
            );
            ruzt_ipc::revoke(BUFFER)?;
            let request = IpcMessage {
                label: console::CHECK_DMA_REVOKED,
                ..IpcMessage::default()
            };
            ruzt_ipc::send(ROOTSRV_CONSOLE_REQUEST, &request)?;
            ruzt_ipc::recv(ROOTSRV_CONSOLE_REPLY, &mut response)?;
            assert_eq!(response.label, console::DMA_CHECKED);
            true
        }
        console::DMA_UNAVAILABLE => false,
        _ => return Err(ErrorCode::BadMessage),
    };
    assert_eq!(
        read_pci_config(ROOTSRV_PCI_CONTROL, address, 4)? & PCI_BUS_MASTER,
        0
    );
    ruzt_ipc::delete(BUFFER)?;
    allocate_dma_buffer(BUDGET, SPARE, BUFFER_BITS)?;
    map_dma_buffer(SPARE, WINDOW, false)?;
    // SAFETY: The reallocated buffer is mapped read-only and unbound.
    unsafe {
        assert_eq!((WINDOW as *const u64).read_volatile(), 0);
        assert_eq!(
            ((WINDOW + FRAME_BYTES as u64) as *const u64).read_volatile(),
            0
        );
    }
    unmap_dma_buffer(SPARE)?;
    ruzt_ipc::delete(SPARE)?;
    ruzt_ipc::delete(BUDGET)?;
    if transferred {
        write_line("rootsrv: delegated DMA round trip, revocation and reclamation verified");
    }
    Ok(())
}

fn verify_program_budget_reclaimed() {
    for slot in PROGRAM_BUDGET_HALVES {
        ruzt_ipc::split_untyped(PROGRAM_BUDGET, slot, PROGRAM_BUDGET_BITS - 1)
            .expect("reclaim the console address-space budget");
    }
    for slot in PROGRAM_BUDGET_HALVES {
        ruzt_ipc::delete(slot).expect("return the reclaimed span to the program budget");
    }
    write_line("rootsrv: console address-space budget reclaimed");
}

fn main() -> ! {
    #[cfg(feature = "qemu-boot-programs-test")]
    check_boot_programs();
    pci_service::start().expect("start supervised PCI discovery");
    ruzt_driver_sdk::claim_irq(ROOTSRV_IRQ_CONTROL, ROOTSRV_KEYBOARD_IRQ, 1)
        .expect("claim PS/2 keyboard IRQ");
    ruzt_driver_sdk::bind_irq(ROOTSRV_KEYBOARD_IRQ).expect("bind PS/2 keyboard IRQ");
    let mut console_is_open = run_console();
    check_cspace();
    check_anonymous_memory();
    check_heap_growth();
    #[cfg(feature = "qemu-gpu-test")]
    display_service::verify_gpu().expect("supervise GPU fixture");
    block_service::start().expect("start native block service");
    #[cfg(not(feature = "qemu-sealed-volume-test"))]
    file_service::start().expect("start native filesystem service");
    #[cfg(all(
        feature = "qemu-sealed-volume-test",
        not(feature = "qemu-sealed-brokered-test")
    ))]
    if file_service::start().is_err() {
        write_line("rootsrv: sealed fixture refused startup; no root granted");
    }
    #[cfg(not(feature = "qemu-gpu-test"))]
    let mut gpu = display_service::start_normal();

    #[cfg(all(
        feature = "qemu-sealed-brokered-test",
        not(feature = "qemu-strict-storage-test")
    ))]
    if broker_fixture::start().is_err() {
        write_line("rootsrv: encrypted filesrv refused TPM-backed startup; no root granted");
    }

    #[cfg(feature = "qemu-strict-storage-test")]
    if strict_storage_fixture::start().is_err() {
        write_line("rootsrv: encrypted filesrv refused TPM-backed startup; no root granted");
    }

    assert_eq!(
        ruzt_driver_sdk::wait_irq(u64::MAX),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        ruzt_driver_sdk::read_port_u8(ROOTSRV_KEYBOARD_IRQ),
        Err(ErrorCode::InvalidCap)
    );
    assert_eq!(
        ruzt_driver_sdk::write_port_u8(ROOTSRV_KEYBOARD_DATA, 0),
        Err(ErrorCode::CapRightsViolation)
    );
    assert!(matches!(
        ruzt_driver_sdk::framebuffer_info(ROOTSRV_KEYBOARD_IRQ),
        Err(ErrorCode::InvalidCap)
    ));
    let mut tile = match tile::Tile::from_capability(ROOTSRV_FRAMEBUFFER) {
        Ok(tile) => tile,
        Err(ErrorCode::InvalidCap) => None,
        Err(error) => panic!("framebuffer capability failed: {error:?}"),
    };
    if tile.is_some() {
        write_line("rootsrv: framebuffer tile drawn");
    }
    let mut inputs = input_service::Inputs::start();
    let mut input_probe = input_service::Probe::default();
    let mut ps2_first = false;
    write_line("rootsrv: press Space to test keyboard input");
    #[cfg(feature = "qemu-input-test")]
    inputs.verify().expect("run native input fixture");
    #[cfg(feature = "dev-volume")]
    let mut monitor_filesystem = !cfg!(any(
        feature = "qemu-sealed-volume-test",
        feature = "authorized-storage"
    ));
    #[cfg(feature = "dev-volume")]
    let mut recovery_available = true;
    loop {
        let mut sources = [0; ruzt_abi::MAX_WAIT_SOURCES];
        let mut count = 0;
        #[cfg(feature = "dev-volume")]
        let filesystem_index = monitor_filesystem.then(|| {
            let index = count;
            sources[count] = file_service::status_slot();
            count += 1;
            index
        });
        #[cfg(not(feature = "qemu-gpu-test"))]
        let gpu_index = gpu.as_ref().map(|gpu| {
            let index = count;
            sources[count] = gpu.status_slot();
            count += 1;
            index
        });
        let console_index = console_is_open.then(|| {
            let index = count;
            sources[count] = ROOTSRV_CONSOLE_REPLY;
            count += 1;
            index
        });
        let mut native = [0; input_service::MAX];
        let native_count = inputs.sources(&mut native);
        // Give each device a chance when IRQ1 and the typed endpoints are
        // busy simultaneously. Lifecycle work remains higher priority.
        let ps2_index = if ps2_first {
            count
        } else {
            count + native_count
        };
        let input_base = count + usize::from(ps2_first);
        sources[ps2_index] = ROOTSRV_KEYBOARD_IRQ;
        sources[input_base..input_base + native_count].copy_from_slice(&native[..native_count]);
        count += 1 + native_count;
        let event = ruzt_ipc::wait_any(&sources[..count]).expect("wait for supervised events");
        let index = event.index as usize;
        #[cfg(not(feature = "qemu-gpu-test"))]
        if gpu_index == Some(index) && event.kind == WAIT_PROCESS_EXITED {
            display_service::handle_exit(&mut gpu);
            continue;
        }
        if (input_base..input_base + native_count).contains(&index) {
            ps2_first = true;
            if let Some((source, ev)) = inputs.handle(index - input_base, event) {
                input_probe.accept(source, ev, &mut tile);
                #[cfg(feature = "qemu-input-test")]
                debug_print(format_args!("native input: {ev:?}\n"));
            }
            continue;
        }
        match event.kind {
            #[cfg(feature = "dev-volume")]
            WAIT_PROCESS_EXITED if filesystem_index == Some(index) => {
                // Bound automatic recovery even if replacement services repeatedly
                // fail. Never strand independent input/console behind a retry loop.
                let recovered = if recovery_available {
                    recovery_available = false;
                    file_service::remount_after_exit().is_ok()
                } else {
                    // Do not leave stale client endpoints or a writable driver
                    // running simply because there is no retry budget.
                    let _ = file_service::take_offline_after_exit();
                    false
                };
                if !recovered {
                    monitor_filesystem = false;
                    write_line("rootsrv: native filesystem offline; no further retries this boot");
                } else {
                    #[cfg(all(
                        feature = "qemu-remount-test",
                        not(feature = "qemu-sealed-volume-test")
                    ))]
                    file_service::stop_replacement().expect("stop the test replacement");
                }
            }
            WAIT_ENDPOINT_CLOSED if console_index == Some(index) => console_is_open = false,
            WAIT_MESSAGE if console_index == Some(index) => {}
            WAIT_IRQ if index == ps2_index => {
                ps2_first = false;
                let scancode = ruzt_driver_sdk::read_port_u8(ROOTSRV_KEYBOARD_DATA)
                    .expect("read PS/2 keyboard data");
                ruzt_driver_sdk::acknowledge_irq(ROOTSRV_KEYBOARD_IRQ)
                    .expect("re-arm PS/2 keyboard IRQ");
                // Drain the IRQ even when VirtIO is active, but accept exactly one
                // keyboard so a mirrored host event cannot trigger two actions.
                if !inputs.has(ruzt_abi::input::Source::Keyboard) && scancode == 0x39 {
                    if let Some(tile) = &mut tile {
                        tile.toggle();
                    }
                    write_line("rootsrv: Space key received");
                }
            }
            kind => panic!("unexpected supervisor event {kind} at index {index}"),
        }
    }
}

fn check_cspace() {
    use ruzt_abi::cptr_path;

    const BUDGET: u64 = 24;
    const TABLE: u8 = 25;
    const READER: u8 = 26;
    const COPY: u64 = 27;
    let table = u64::from(TABLE);
    let reader = u64::from(READER);
    let inner = cptr_path(&[TABLE, 0]).unwrap();
    let notification = cptr_path(&[TABLE, 0, 1]).unwrap();
    let read_path = cptr_path(&[READER, 0, 1]).unwrap();

    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, BUDGET, 13).expect("reserve two CNode pages");
    ruzt_ipc::create_cnode(BUDGET, table, 1).expect("create outer table");
    ruzt_ipc::create_cnode(BUDGET, inner, 1).expect("create nested table");
    assert_eq!(
        ruzt_ipc::retype(BUDGET, notification, RetypeKind::Notification),
        Err(ErrorCode::NoMemory)
    );
    ruzt_ipc::retype(ROOTSRV_UNTYPED, notification, RetypeKind::Notification)
        .expect("place notification in the nested table");
    ruzt_ipc::mint(table, reader, CapRights::READ, 0).expect("make a read-only view");
    assert_eq!(
        ruzt_ipc::delete(read_path),
        Err(ErrorCode::CapRightsViolation)
    );
    assert_eq!(ruzt_ipc::wait_any(&[]), Err(ErrorCode::BadMessage));
    assert_eq!(
        ruzt_ipc::wait_any(&[read_path; ruzt_abi::MAX_WAIT_SOURCES + 1]),
        Err(ErrorCode::BadMessage)
    );
    ruzt_ipc::signal(notification).expect("signal through a nested path");
    assert_eq!(
        ruzt_ipc::wait_any(&[read_path, u64::MAX]),
        Err(ErrorCode::InvalidCap)
    );
    let event = ruzt_ipc::wait_any_until(&[read_path], 0).expect("poll the ready notification");
    assert_eq!((event.index, event.kind), (0, WAIT_NOTIFICATION));
    check_deadlines(read_path);
    assert_eq!(
        ruzt_ipc::move_cap(table, cptr_path(&[TABLE, 1]).unwrap()),
        Err(ErrorCode::BadMessage)
    );
    ruzt_ipc::mint(notification, COPY, CapRights::WRITE, 0).expect("mint from nested slot");
    ruzt_ipc::revoke(notification).expect("revoke through a nested path");
    assert_eq!(ruzt_ipc::signal(COPY), Err(ErrorCode::InvalidCap));

    ruzt_ipc::revoke(BUDGET).expect("reclaim both CNodes and their slots");
    assert_eq!(ruzt_ipc::signal(notification), Err(ErrorCode::InvalidCap));
    assert_eq!(ruzt_ipc::signal(read_path), Err(ErrorCode::InvalidCap));
    for slot in [table, reader] {
        ruzt_ipc::retype(BUDGET, slot, RetypeKind::Endpoint).expect("reuse reclaimed CNode page");
        // Keep the first page reserved until both allocations have succeeded.
    }
    ruzt_ipc::revoke(BUDGET).expect("release test endpoints");
    ruzt_ipc::delete(BUDGET).expect("release the CNode budget");
    write_line("rootsrv: nested capability lookup, revocation and budgets verified");
}

fn check_deadlines(notification: u64) {
    use ruzt_runtime::syscall::{monotonic_ns, sleep_until};

    assert_eq!(
        ruzt_ipc::wait_any_until(&[notification], 0),
        Err(ErrorCode::TimedOut)
    );
    let deadline = monotonic_ns().expect("read the monotonic clock") + 30_000_000;
    assert_eq!(
        ruzt_ipc::wait_any_until(&[notification], deadline),
        Err(ErrorCode::TimedOut)
    );
    let after_wait = monotonic_ns().expect("read clock after the timed wait");
    assert!(after_wait >= deadline);

    let wake_at = after_wait + 30_000_000;
    sleep_until(wake_at).expect("sleep without any wait sources");
    assert!(monotonic_ns().expect("read clock after sleep") >= wake_at);
    write_line("rootsrv: timed wait and sleep woke at monotonic deadlines");
}

fn check_heap_growth() {
    use alloc::alloc::{alloc, dealloc, Layout};
    use ruzt_abi::{USER_HEAP_INITIAL_BYTES, USER_HEAP_START};

    let first_extension = USER_HEAP_START + USER_HEAP_INITIAL_BYTES as u64;
    assert_eq!(
        ruzt_ipc::map_anonymous(PROCESS_ADDRESS_SPACE, first_extension, 1, true),
        Err(ErrorCode::MappingExists),
    );
    // A page-aligned allocation larger than the entire bootstrap heap.
    let layout = Layout::from_size_align(
        USER_HEAP_INITIAL_BYTES + FRAME_BYTES - size_of::<usize>(),
        FRAME_BYTES * 2,
    )
    .unwrap();
    // SAFETY: The layout is valid and nonempty. The allocation is checked
    // before any access and released below with the same layout.
    let pointer = unsafe { alloc(layout) };
    assert!(!pointer.is_null());
    assert_eq!(pointer.addr() % layout.align(), 0);
    assert_eq!(
        ruzt_ipc::unmap_anonymous(PROCESS_ADDRESS_SPACE, first_extension, 1),
        Err(ErrorCode::NotFound),
    );
    // SAFETY: The successful allocation covers all of these bytes.
    unsafe {
        let last = pointer.add(layout.size() - 1);
        last.write_volatile(0xa5);
        assert_eq!(last.read_volatile(), 0xa5);
        dealloc(pointer, layout);
    }
    write_line("rootsrv: aligned allocation grew the runtime heap");
}

fn check_anonymous_memory() {
    const BASE: u64 = 0x5a00_0000;
    const SECOND: u64 = BASE + FRAME_BYTES as u64;
    let space = PROCESS_ADDRESS_SPACE;
    ruzt_ipc::map_anonymous(space, SECOND, 1, true).expect("map one private page");
    // SAFETY: The page was mapped writable and belongs to this process.
    unsafe { (SECOND as *mut u8).write_volatile(0xa5) };
    assert_eq!(
        ruzt_ipc::map_anonymous(space, BASE, 2, true),
        Err(ErrorCode::MappingExists),
    );
    ruzt_ipc::map_anonymous(space, BASE, 1, true).expect("reuse address from rolled-back mapping");
    assert_eq!(
        ruzt_ipc::unmap_anonymous(space, BASE, 3),
        Err(ErrorCode::NotFound),
    );
    // SAFETY: The failed range operations preserved this existing mapping.
    assert_eq!(unsafe { (SECOND as *const u8).read_volatile() }, 0xa5);
    let crossing = SECOND - 4;
    let earliest = ruzt_runtime::syscall::monotonic_ns().expect("read clock before split copy");
    assert_eq!(read_clock_at(crossing), Ok(()));
    // SAFETY: The syscall wrote the two aligned halves in writable private pages.
    let copied = unsafe {
        let low = (crossing as *const u32).read_volatile();
        let high = (SECOND as *const u32).read_volatile();
        u64::from(low) | (u64::from(high) << 32)
    };
    let latest = ruzt_runtime::syscall::monotonic_ns().expect("read clock after split copy");
    assert!((earliest..=latest).contains(&copied));

    ruzt_ipc::unmap_anonymous(space, SECOND, 1).expect("unmap part of the private range");
    ruzt_ipc::map_anonymous(space, SECOND, 1, false).expect("remap as read-only");
    // SAFETY: The first page stays writable across the second-page remap.
    unsafe { (crossing as *mut u32).write_volatile(u32::MAX) };
    assert_eq!(read_clock_at(crossing), Err(ErrorCode::BadMessage));
    // SAFETY: The first page stays mapped and should not have been modified.
    assert_eq!(
        unsafe { (crossing as *const u32).read_volatile() },
        u32::MAX
    );
    // SAFETY: The second page is mapped readable after remapping.
    assert_eq!(unsafe { (SECOND as *const u8).read_volatile() }, 0);
    ruzt_ipc::unmap_anonymous(space, BASE, 2).expect("return both private pages");
    write_line("rootsrv: anonymous memory rolled back and reused zeroed");
    write_line("rootsrv: syscall copy checked both pages before writing");
}

fn read_clock_at(address: u64) -> Result<(), ErrorCode> {
    // SAFETY: The caller supplies a controlled address in private pages. It
    // exercises the kernel's validation of the entire output range.
    let status = unsafe {
        ruzt_runtime::syscall::syscall(
            ruzt_abi::SyscallNumber::MonotonicTime,
            address,
            0,
            0,
            0,
            0,
            0,
        )
    };
    ErrorCode::from_u64(status)
}

fn split_service_budgets() {
    assert_eq!(
        ruzt_ipc::split_untyped(SESSION_BUDGET, LOCAL_BUDGET, SERVICE_BUDGET_BITS + 1),
        Err(ErrorCode::BadMessage)
    );
    for budget in [LOCAL_BUDGET, CONSOLE_BUDGET] {
        ruzt_ipc::split_untyped(SESSION_BUDGET, budget, SERVICE_BUDGET_BITS)
            .expect("reserve a service RAM budget");
    }
    assert_eq!(
        ruzt_ipc::retype(SESSION_BUDGET, ROOTSRV_CONSOLE_FRAME, RetypeKind::Frame),
        Err(ErrorCode::NoMemory)
    );
}
