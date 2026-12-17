//! Supervise at most two independent input functions. Each process can send
//! only on its own private endpoint. Endpoints close before old device/memory
//! descendants are revoked. A restarted instance cannot replay prior events.
use ruzt_abi::{
    cptr_path,
    input::{Event, Source},
    CapRights, CapTransferSlot, ErrorCode, IpcMessage, RetypeKind, WaitEvent,
    ROOTSRV_BOOT_PROGRAMS, ROOTSRV_PCI_CONTROL, ROOTSRV_UNTYPED, WAIT_ENDPOINT_CLOSED,
    WAIT_MESSAGE,
};
const TABLE: u64 = 48;
const PROGRAM: u8 = 0;
const CONTROL: u8 = 1;
const EVENTS: u8 = 2;
const DEVICE: u8 = 3;
const MEMORY: u8 = 4;
const STATUS: u8 = 5;
#[cfg(feature = "qemu-input-test")]
const STALE: u8 = 6;
const MAX: usize = 2;
fn slot(i: usize, kind: u8) -> u64 {
    cptr_path(&[TABLE as u8, kind + i as u8 * 8]).unwrap()
}

fn until(after: u64) -> Result<u64, ErrorCode> {
    Ok(ruzt_runtime::syscall::monotonic_ns()?.saturating_add(after))
}
fn wait_for(cap: u64) -> Result<WaitEvent, ErrorCode> {
    ruzt_ipc::wait_any_until(&[cap], until(10_000_000_000)?)
}
#[cfg(feature = "qemu-input-test")]
fn command(cap: u64, m: &IpcMessage) -> Result<(), ErrorCode> {
    ruzt_ipc::send_until(cap, m, until(1_000_000_000)?)
}

pub(super) struct Inputs {
    kinds: [Option<Source>; MAX],
}
impl Inputs {
    pub(super) fn start() -> Result<Self, ErrorCode> {
        let mut set = Self { kinds: [None; MAX] };
        let mut cursor = 0;
        let mut n = 0;
        let mut table = false;
        while n < MAX {
            let Some(func) = super::pci_service::next(cursor)? else {
                break;
            };
            cursor = func.address.bits() + 1;
            if func.vendor_device != 0x1052_1af4 {
                continue;
            }
            if !table {
                ruzt_ipc::create_cnode(ROOTSRV_UNTYPED, TABLE, 4)?;
                ruzt_ipc::open_boot_program(
                    ROOTSRV_BOOT_PROGRAMS,
                    "virtioinputd",
                    slot(0, PROGRAM),
                )?;
                table = true;
            }
            ruzt_driver_sdk::claim_pci_device(ROOTSRV_PCI_CONTROL, slot(n, DEVICE), func.address)?;
            if let Err(e) = ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, slot(n, MEMORY), 21) {
                ruzt_ipc::delete(slot(n, DEVICE))?;
                return Err(e);
            }
            match spawn(n)? {
                Some(kind) => {
                    set.kinds[n] = Some(kind);
                    n += 1;
                }
                None => {
                    ruzt_ipc::delete(slot(n, MEMORY))?;
                    ruzt_ipc::delete(slot(n, DEVICE))?;
                }
            }
        }
        if set.has(Source::Keyboard) && set.has(Source::Pointer) {
            super::write_line("rootsrv: isolated native keyboard and pointer ready");
        }
        #[cfg(feature = "qemu-input-test")]
        if n == 2 {
            set.verify_restart()?
        }
        Ok(set)
    }
    pub(super) fn has(&self, kind: Source) -> bool {
        self.kinds.contains(&Some(kind))
    }
    pub(super) fn sources(&self, out: &mut [u64; MAX]) -> usize {
        let mut count = 0;
        for (i, kind) in self.kinds.iter().enumerate() {
            if kind.is_some() {
                out[count] = slot(i, EVENTS);
                count += 1;
            }
        }
        count
    }
    pub(super) fn handle(
        &mut self,
        index: usize,
        event: WaitEvent,
    ) -> Result<Option<(Source, Event)>, ErrorCode> {
        let (i, old) = self
            .kinds
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|s| (i, s)))
            .nth(index)
            .ok_or(ErrorCode::BadMessage)?;
        match event.kind {
            WAIT_MESSAGE => Ok(old.decode(&event.message).ok().map(|ev| (old, ev))),
            WAIT_ENDPOINT_CLOSED => {
                retire(i)?;
                self.kinds[i] = spawn(i)?;
                if self.kinds[i] != Some(old) {
                    super::write_line("rootsrv: input source changed or went offline");
                } else {
                    super::write_line("rootsrv: input service restarted with fresh endpoints");
                }
                Ok(Some((old, Event::Reset)))
            }
            _ => Err(ErrorCode::BadMessage),
        }
    }
    #[cfg(feature = "qemu-input-test")]
    fn verify_restart(&mut self) -> Result<(), ErrorCode> {
        let i = self
            .kinds
            .iter()
            .position(|k| *k == Some(Source::Keyboard))
            .ok_or(ErrorCode::NotFound)?;
        // No process besides the supervisor is granted the control endpoint.
        // A read-only child alias cannot send and the alias of the old control
        // cannot command the replacement. A malformed control cannot emit data.
        ruzt_ipc::mint(slot(i, CONTROL), slot(i, STALE), CapRights::READ, 0)?;
        assert_eq!(
            command(slot(i, STALE), &IpcMessage::default()),
            Err(ErrorCode::CapRightsViolation)
        );
        ruzt_ipc::delete(slot(i, STALE))?;
        command(slot(i, CONTROL), &IpcMessage::default())?;
        let bad = wait_for(slot(i, EVENTS))?;
        assert_eq!(bad.kind, WAIT_MESSAGE);
        let bad = bad.message;
        assert_eq!(bad.label, ruzt_abi::input::BAD_REQUEST);
        assert!(Source::Keyboard.decode(&bad).is_err());
        ruzt_ipc::mint(slot(i, CONTROL), slot(i, STALE), CapRights::WRITE, 0)?;
        command(
            slot(i, CONTROL),
            &IpcMessage {
                label: ruzt_abi::input::TEST_EXIT,
                ..IpcMessage::default()
            },
        )?;
        let event = wait_for(slot(i, EVENTS))?;
        assert_eq!(event.kind, WAIT_ENDPOINT_CLOSED);
        assert_eq!(
            self.handle(i, event)?,
            Some((Source::Keyboard, Event::Reset))
        );
        assert_eq!(self.kinds[i], Some(Source::Keyboard));
        assert_eq!(
            command(slot(i, STALE), &IpcMessage::default()),
            Err(ErrorCode::NotFound)
        );
        ruzt_ipc::delete(slot(i, STALE))?;
        super::write_line(
            "rootsrv: input control attenuation, stale endpoint and restarted keyboard verified",
        );
        // Remain alive but decline to receive the real key the host is about
        // to inject. Waiting solely on process status cannot rendezvous with it.
        super::write_line("rootsrv: stall keyboard delivery now");
        let status_event = ruzt_ipc::wait_any_until(&[slot(i, STATUS)], until(20_000_000_000)?)?;
        assert_eq!(status_event.kind, ruzt_abi::WAIT_PROCESS_EXITED);
        let status = ruzt_ipc::poll_process(slot(i, STATUS))?;
        assert_eq!(status.kind, ruzt_abi::PROCESS_EXITED);
        assert_eq!(status.code, ruzt_abi::input::STALLED_CONSUMER);
        let closed = wait_for(slot(i, EVENTS))?;
        assert_eq!(closed.kind, WAIT_ENDPOINT_CLOSED);
        assert_eq!(
            self.handle(i, closed)?,
            Some((Source::Keyboard, Event::Reset))
        );
        assert_eq!(self.kinds[i], Some(Source::Keyboard));
        super::write_line("rootsrv: stalled consumer withdrew event and reset only the keyboard");
        Ok(())
    }
}
fn retire(i: usize) -> Result<(), ErrorCode> {
    if wait_for(slot(i, STATUS))?.kind != ruzt_abi::WAIT_PROCESS_EXITED {
        return Err(ErrorCode::BadMessage);
    }
    ruzt_ipc::poll_process(slot(i, STATUS))?;
    ruzt_ipc::revoke(slot(i, DEVICE))?;
    ruzt_ipc::revoke(slot(i, MEMORY))?;
    for k in [STATUS, CONTROL, EVENTS] {
        ruzt_ipc::delete(slot(i, k))?
    }
    Ok(())
}
fn spawn(i: usize) -> Result<Option<Source>, ErrorCode> {
    ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(i, CONTROL), RetypeKind::Endpoint)?;
    if let Err(e) = ruzt_ipc::retype(ROOTSRV_UNTYPED, slot(i, EVENTS), RetypeKind::Endpoint) {
        ruzt_ipc::delete(slot(i, CONTROL))?;
        return Err(e);
    }
    let mut msg = IpcMessage {
        cap_count: 4,
        ..IpcMessage::default()
    };
    for (g, (k, rights)) in msg.caps.iter_mut().zip([
        (CONTROL, CapRights::READ),
        (EVENTS, CapRights::WRITE),
        (DEVICE, CapRights::READ.union(CapRights::WRITE)),
        (MEMORY, CapRights::WRITE),
    ]) {
        *g = CapTransferSlot {
            cptr: slot(i, k),
            rights,
            badge: 0,
        };
    }
    if let Err(e) =
        ruzt_ipc::spawn_program(slot(0, PROGRAM), slot(i, STATUS), &msg, 3, slot(i, MEMORY))
    {
        ruzt_ipc::delete(slot(i, EVENTS))?;
        ruzt_ipc::delete(slot(i, CONTROL))?;
        return Err(e);
    }
    match wait_for(slot(i, EVENTS)) {
        Ok(e) if e.kind == WAIT_MESSAGE => {
            if let Ok(source) = Source::from_ready(&e.message) {
                return Ok(Some(source));
            }
        }
        Ok(e) if e.kind == WAIT_ENDPOINT_CLOSED => {
            retire(i)?;
            return Ok(None);
        }
        Err(ErrorCode::TimedOut) => {}
        Err(error) => return Err(error),
        _ => {}
    }
    // Malformed or absent readiness: cancel the child's endpoints and device
    // rights. Only retire after bounded confirmation of exit; on a second
    // timeout retain the old status/budget rather than reuse live resources.
    for k in [CONTROL, EVENTS, DEVICE] {
        ruzt_ipc::revoke(slot(i, k))?;
    }
    retire(i)?;
    Ok(None)
}

#[cfg(feature = "qemu-input-test")]
pub(super) fn fixture() -> Result<(), ErrorCode> {
    let mut inputs = Inputs::start()?;
    assert!(inputs.has(Source::Keyboard) && inputs.has(Source::Pointer));
    let mut sources = [0; MAX];
    loop {
        let n = inputs.sources(&mut sources);
        let event = ruzt_ipc::wait_any(&sources[..n])?;
        if let Some((_source, ev)) = inputs.handle(event.index as usize, event)? {
            ruzt_runtime::debug_print(format_args!("native input: {ev:?}\n"));
        }
    }
}
