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

fn slot(index: u8) -> u64 {
    cptr_path(&[TABLE, index]).unwrap()
}

pub(super) struct Display {
    width: u32,
    height: u32,
}
pub(super) fn start() -> Result<Option<Display>, ErrorCode> {
    let Some(address) = super::pci_service::find(0x1050_1af4)? else {
        return Ok(None);
    };
    ruzt_ipc::create_cnode(ROOTSRV_UNTYPED, u64::from(TABLE), 4)?;
    ruzt_ipc::open_boot_program(ROOTSRV_BOOT_PROGRAMS, "virtiogpud", slot(PROGRAM))?;
    ruzt_driver_sdk::claim_pci_device(ROOTSRV_PCI_CONTROL, slot(DEVICE), address)?;
    // 2 MiB of private DMA, plus process image, heap, stacks and page tables.
    ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, slot(MEMORY), 22)?;
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(FRAME), RetypeKind::Frame)?;
    let mut display = Display {
        width: 0,
        height: 0,
    };
    display.spawn()?;
    Ok(Some(display))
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
        let geometry = exchange(&IpcMessage {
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
        verify(exchange(&attach)?)
    }

    pub(super) fn geometry(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub(super) fn stage(&mut self, r: display::Region, bgrx: &[u8]) -> Result<(), ErrorCode> {
        if r.bytes() != Some(bgrx.len())
            || r.x.checked_add(r.width).is_none_or(|v| v > self.width)
            || r.y.checked_add(r.height).is_none_or(|v| v > self.height)
        {
            return Err(ErrorCode::BadMessage);
        }
        ruzt_ipc::write_frame(slot(FRAME), 0, bgrx)?;
        verify(exchange(&r.message())?)
    }
    pub(super) fn present(&mut self) -> Result<(), ErrorCode> {
        verify(exchange(&IpcMessage {
            label: display::PRESENT,
            ..Default::default()
        })?)
    }

    /// Only call after a closed endpoint (NotFound). Do not retry a partially
    /// composed batch: the replacement has a new resource and blank backing.
    pub(super) fn recover(&mut self) -> Result<(), ErrorCode> {
        ruzt_ipc::wait_process(slot(STATUS))?;
        for i in [DEVICE, MEMORY, FRAME] {
            ruzt_ipc::revoke(slot(i))?;
        }
        for i in [REQUEST, REPLY, STATUS] {
            ruzt_ipc::delete(slot(i))?;
        }
        self.spawn()
    }
}

fn exchange(req: &IpcMessage) -> Result<IpcMessage, ErrorCode> {
    ruzt_ipc::send(slot(REQUEST), req)?;
    let mut reply = IpcMessage::default();
    ruzt_ipc::recv(slot(REPLY), &mut reply)?;
    Ok(reply)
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
        exchange(&IpcMessage {
            label: display::TEST_EXIT,
            ..Default::default()
        }),
        Err(ErrorCode::NotFound)
    );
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
