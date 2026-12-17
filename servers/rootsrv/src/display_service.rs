//! The exclusive scanout consumer has a private staging frame; only the GPU
//! service holds the PCI lease. A replacement starts blank, so its consumer
//! must requery geometry and repaint all content before committing a frame.
use ruzt_abi::{
    cptr_path, display, CapRights, CapTransferSlot, ErrorCode, IpcMessage, RetypeKind,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_PCI_CONTROL, ROOTSRV_UNTYPED,
};
const TABLE: u8 = 49;
const REQUEST: u8 = 0;
const REPLY: u8 = 1;
const PROGRAM: u8 = 2;
const STATUS: u8 = 3;
const MEMORY: u8 = 4;
const DEVICE: u8 = 5;
const FRAME: u8 = 6;
const RPC_TIMEOUT_NS: u64 = 6_000_000_000;

fn slot(index: u8) -> u64 {
    cptr_path(&[TABLE, index]).unwrap()
}

pub(super) struct Display {
    width: u32,
    height: u32,
    lost: Option<ErrorCode>,
    running: bool,
    #[cfg(not(feature = "qemu-gpu-test"))]
    retry: bool,
}
fn start() -> Result<Option<Display>, ErrorCode> {
    let Some(address) = super::pci_service::find(0x1050_1af4)? else {
        return Ok(None);
    };
    ruzt_ipc::create_cnode(ROOTSRV_UNTYPED, u64::from(TABLE), 4)?;
    let mut display = Display {
        width: 0,
        height: 0,
        lost: None,
        running: false,
        #[cfg(not(feature = "qemu-gpu-test"))]
        retry: true,
    };
    let result = (|| {
        ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "virtiogpud", slot(PROGRAM))?;
        ruzt_driver_sdk::claim_pci_device(ROOTSRV_PCI_CONTROL, slot(DEVICE), address)?;
        // 2 MiB of private DMA, plus program, heap, stacks and page tables.
        ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, slot(MEMORY), 22)?;
        ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(FRAME), RetypeKind::Frame)?;
        display.spawn()
    })();
    if let Err(error) = result {
        debug_assert!(!display.running);
        ruzt_ipc::delete(u64::from(TABLE))?;
        return Err(error);
    }
    Ok(Some(display))
}

#[cfg(not(feature = "qemu-gpu-test"))]
pub(super) fn start_normal() -> Option<Display> {
    match start() {
        Ok(Some(mut gpu)) => {
            gpu.announce();
            Some(gpu)
        }
        Ok(None) => None,
        Err(error) => {
            ruzt_runtime::debug_print(format_args!(
                "rootsrv: optional VirtIO GPU unavailable: {error:?}\n"
            ));
            None
        }
    }
}

// The supervisor handles only kernel-confirmed process exit, not a guessed
// failure from an RPC deadline. One replacement, then keep fallback alive.
#[cfg(not(feature = "qemu-gpu-test"))]
pub(super) fn handle_exit(display: &mut Option<Display>) {
    let Some(mut gpu) = display.take() else {
        return;
    };
    if let Err(error) = gpu.retire() {
        ruzt_runtime::debug_print(format_args!(
            "rootsrv: optional VirtIO GPU stopped; cleanup deferred: {error:?}\n"
        ));
        return;
    }
    if core::mem::take(&mut gpu.retry) {
        match gpu.spawn() {
            Ok(()) => {
                super::write_line("rootsrv: replacing optional VirtIO GPU with fresh endpoints");
                gpu.announce();
                *display = Some(gpu);
                return;
            }
            Err(error) => ruzt_runtime::debug_print(format_args!(
                "rootsrv: GPU replacement could not start: {error:?}\n"
            )),
        }
    }
    match ruzt_ipc::delete(u64::from(TABLE)) {
        Ok(()) => super::write_line("rootsrv: optional VirtIO GPU retired; continuing without it"),
        Err(error) => ruzt_runtime::debug_print(format_args!(
            "rootsrv: GPU resources remain unavailable: {error:?}\n"
        )),
    }
}

impl Display {
    fn spawn(&mut self) -> Result<(), ErrorCode> {
        ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(REQUEST), RetypeKind::Endpoint)?;
        if let Err(e) = ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(REPLY), RetypeKind::Endpoint) {
            ruzt_ipc::delete(slot(REQUEST))?;
            return Err(e);
        }
        let mut grants = IpcMessage {
            cap_count: 4,
            ..Default::default()
        };
        for (cap, (index, rights)) in grants.caps.iter_mut().zip([
            (REQUEST, CapRights::READ),
            (REPLY, CapRights::WRITE),
            (DEVICE, CapRights::READ.union(CapRights::WRITE)),
            (MEMORY, CapRights::WRITE),
        ]) {
            *cap = CapTransferSlot {
                cptr: slot(index),
                rights,
                badge: 0,
            };
        }
        if let Err(e) =
            ruzt_ipc::spawn_program(slot(PROGRAM), slot(STATUS), &grants, 3, slot(MEMORY))
        {
            ruzt_ipc::delete(slot(REPLY))?;
            ruzt_ipc::delete(slot(REQUEST))?;
            return Err(e);
        }
        self.running = true;
        self.lost = None;
        Ok(())
    }

    #[cfg(not(feature = "qemu-gpu-test"))]
    fn announce(&mut self) {
        match self.initialize() {
            Ok(()) => ruzt_runtime::debug_print(format_args!(
                "rootsrv: isolated VirtIO GPU ready at {}x{}\n",
                self.width, self.height
            )),
            Err(error) => ruzt_runtime::debug_print(format_args!(
                "rootsrv: optional VirtIO GPU initialization failed: {error:?}\n"
            )),
        }
    }

    #[cfg(not(feature = "qemu-gpu-test"))]
    pub(super) fn status_slot(&self) -> u64 {
        slot(STATUS)
    }

    fn initialize(&mut self) -> Result<(), ErrorCode> {
        let geometry = self.exchange(&IpcMessage {
            label: display::GEOMETRY,
            ..Default::default()
        })?;
        if geometry.label != display::GEOMETRY_RESULT
            || geometry.length != 8
            || geometry.flags != 0
            || geometry.cap_count != 0
        {
            return Err(ErrorCode::BadMessage);
        }
        self.width = u32::from_le_bytes(geometry.data[..4].try_into().unwrap());
        self.height = u32::from_le_bytes(geometry.data[4..8].try_into().unwrap());
        if self.width == 0 || self.height == 0 {
            return Err(ErrorCode::BadMessage);
        }
        let mut attach = IpcMessage {
            label: display::ATTACH,
            cap_count: 1,
            ..Default::default()
        };
        attach.caps[0] = CapTransferSlot {
            cptr: slot(FRAME),
            rights: CapRights::READ,
            badge: 0,
        };
        verify(self.exchange(&attach)?)
    }

    #[cfg(feature = "qemu-gpu-test")]
    fn geometry(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    #[cfg(feature = "qemu-gpu-test")]
    fn stage(&mut self, r: display::Region, bgrx: &[u8]) -> Result<(), ErrorCode> {
        self.check_session()?;
        if r.bytes() != Some(bgrx.len())
            || r.x.checked_add(r.width).is_none_or(|v| v > self.width)
            || r.y.checked_add(r.height).is_none_or(|v| v > self.height)
        {
            return Err(ErrorCode::BadMessage);
        }
        ruzt_ipc::write_frame(slot(FRAME), 0, bgrx)?;
        verify(self.exchange(&r.message())?)
    }
    #[cfg(feature = "qemu-gpu-test")]
    fn present(&mut self) -> Result<(), ErrorCode> {
        verify(self.exchange(&IpcMessage {
            label: display::PRESENT,
            ..Default::default()
        })?)
    }

    fn check_session(&self) -> Result<(), ErrorCode> {
        self.lost.map_or(Ok(()), Err)
    }

    fn exchange(&mut self, req: &IpcMessage) -> Result<IpcMessage, ErrorCode> {
        self.exchange_for(req, RPC_TIMEOUT_NS)
    }

    fn exchange_for(&mut self, req: &IpcMessage, budget_ns: u64) -> Result<IpcMessage, ErrorCode> {
        self.check_session()?;
        let deadline = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(budget_ns);
        let response = exchange_until(req, deadline);
        if let Err(error) = response {
            // Fail closed. In particular, a delivered WRITE may still refer to
            // our staging frame. Do not overwrite that frame or consume a later
            // reply as a different command's acknowledgement.
            self.lost = Some(error);
        }
        response
    }

    /// An uncertain batch is never replayed. A timeout is not evidence the
    /// old driver exited: return WouldBlock until the kernel reports status.
    #[cfg(feature = "qemu-gpu-test")]
    fn recover(&mut self) -> Result<(), ErrorCode> {
        self.retire()?;
        self.spawn()?;
        self.initialize()
    }

    fn retire(&mut self) -> Result<(), ErrorCode> {
        ruzt_ipc::poll_process(slot(STATUS))?;
        for i in [DEVICE, MEMORY, FRAME] {
            ruzt_ipc::revoke(slot(i))?;
        }
        for i in [REQUEST, REPLY, STATUS] {
            ruzt_ipc::delete(slot(i))?;
        }
        self.running = false;
        Ok(())
    }
}

fn exchange_until(req: &IpcMessage, deadline: u64) -> Result<IpcMessage, ErrorCode> {
    ruzt_ipc::send_until(slot(REQUEST), req, deadline)?;
    let event = ruzt_ipc::wait_any_until(&[slot(REPLY), slot(STATUS)], deadline)?;
    match event.kind {
        ruzt_abi::WAIT_MESSAGE => Ok(event.message),
        ruzt_abi::WAIT_ENDPOINT_CLOSED | ruzt_abi::WAIT_PROCESS_EXITED => Err(ErrorCode::NotFound),
        _ => Err(ErrorCode::BadMessage),
    }
}
fn verify(reply: IpcMessage) -> Result<(), ErrorCode> {
    if reply == display::result(true) {
        Ok(())
    } else {
        Err(ErrorCode::BadMessage)
    }
}

#[cfg(feature = "qemu-gpu-test")]
pub(super) fn verify_gpu() -> Result<(), ErrorCode> {
    let mut gpu = start()?.ok_or(ErrorCode::NotFound)?;
    gpu.initialize()?;
    let (w, h) = gpu.geometry();
    if (w, h) != (640, 480) {
        return Err(ErrorCode::BadMessage);
    }
    let r = display::Region {
        x: 27,
        y: 37,
        width: 16,
        height: 16,
    };
    let mut tile = [0u8; 16 * 16 * 4];
    for p in tile.chunks_exact_mut(4) {
        p.copy_from_slice(&[0x45, 0x67, 0xa4, 0]);
    }
    gpu.stage(r, &tile)?;
    gpu.stage(display::Region { x: 4, y: 4, ..r }, &tile)?;
    gpu.present()?;
    super::write_line("rootsrv: first fenced GPU scanout is ready for capture");
    // The host captures head 0 before releasing this one-shot fixture barrier.
    loop {
        ruzt_driver_sdk::wait_irq(ruzt_abi::ROOTSRV_KEYBOARD_IRQ)?;
        let scancode = ruzt_driver_sdk::read_port_u8(ruzt_abi::ROOTSRV_KEYBOARD_DATA)?;
        ruzt_driver_sdk::acknowledge_irq(ruzt_abi::ROOTSRV_KEYBOARD_IRQ)?;
        if scancode == 0x39 {
            break;
        }
    }
    // A response to GEOMETRY does not by itself prove a visible scanout: the
    // host checks a pixel on the named GPU head after the second presentation.
    assert_eq!(
        gpu.exchange_for(
            &IpcMessage {
                label: display::TEST_STALL_THEN_EXIT,
                ..Default::default()
            },
            100_000_000
        ),
        Err(ErrorCode::TimedOut)
    );
    assert_eq!(gpu.recover(), Err(ErrorCode::WouldBlock));
    assert_eq!(gpu.stage(r, &[0; 16 * 16 * 4]), Err(ErrorCode::TimedOut));
    let mut first_pixel = [0; 4];
    ruzt_ipc::read_frame(slot(FRAME), 0, &mut first_pixel)?;
    assert_eq!(first_pixel, [0x45, 0x67, 0xa4, 0]);
    super::write_line(
        "rootsrv: GPU deadline preserved the staging frame while the driver remained live",
    );
    let end = ruzt_runtime::syscall::monotonic_ns()?.saturating_add(RPC_TIMEOUT_NS);
    let status = ruzt_ipc::wait_any_until(&[slot(STATUS)], end)?;
    assert_eq!(status.kind, ruzt_abi::WAIT_PROCESS_EXITED);
    assert_eq!(ruzt_ipc::poll_process(slot(STATUS))?.code, 23);
    ruzt_ipc::mint(slot(REQUEST), slot(7), CapRights::WRITE, 0)?;
    gpu.recover()?;
    assert_eq!(
        ruzt_ipc::send(slot(7), &IpcMessage::default()),
        Err(ErrorCode::NotFound)
    );
    ruzt_ipc::delete(slot(7))?;
    for p in tile.chunks_exact_mut(4) {
        p.copy_from_slice(&[0x2f, 0x78, 0xba, 0]);
    }
    gpu.stage(r, &tile)?;
    gpu.present()?;
    super::write_line(
        "rootsrv: replaced GPU driver rejected stale endpoint and presented a fresh scanout",
    );
    Ok(())
}
