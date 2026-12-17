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
pub(super) const MAX: usize = 2;
const REPLACEMENTS: u8 = if cfg!(feature = "qemu-input-test") {
    2
} else {
    1
};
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

#[derive(Clone, Copy)]
struct Input {
    source: Source,
    replacements: u8,
}

pub(super) struct Inputs {
    devices: [Option<Input>; MAX],
    first: usize,
}
impl Inputs {
    pub(super) fn start() -> Self {
        let mut set = Self {
            devices: [None; MAX],
            first: 0,
        };
        if let Err(error) = set.discover() {
            ruzt_runtime::debug_print(format_args!(
                "rootsrv: native input discovery stopped: {error:?}\n"
            ));
        }
        if set.has(Source::Keyboard) && set.has(Source::Pointer) {
            super::write_line("rootsrv: isolated native keyboard and pointer ready");
        }
        set
    }

    fn discover(&mut self) -> Result<(), ErrorCode> {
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
                // An older archive may omit this optional service. Leave PS/2
                // available, and don't claim a device before obtaining the image.
                ruzt_ipc::create_cnode(ROOTSRV_UNTYPED, TABLE, 4)?;
                ruzt_ipc::open_boot_program(
                    ROOTSRV_BOOT_PROGRAMS,
                    "virtioinputd",
                    slot(0, PROGRAM),
                )?;
                table = true;
            }
            if let Err(error) = ruzt_driver_sdk::claim_pci_device(
                ROOTSRV_PCI_CONTROL,
                slot(n, DEVICE),
                func.address,
            ) {
                ruzt_runtime::debug_print(format_args!(
                    "rootsrv: input PCI lease unavailable: {error:?}\n"
                ));
                continue;
            }
            if let Err(error) = ruzt_ipc::split_untyped(ROOTSRV_UNTYPED, slot(n, MEMORY), 21) {
                ruzt_ipc::delete(slot(n, DEVICE))?;
                return Err(error);
            }
            match spawn(n) {
                Ok(Some(source)) if !self.has(source) => {
                    self.devices[n] = Some(Input {
                        source,
                        replacements: REPLACEMENTS,
                    });
                    n += 1;
                }
                Ok(Some(_)) => {
                    // Do not consume an independent source slot on a second
                    // keyboard/pointer. Revoke before scanning further.
                    disconnect(n)?;
                    release(n)?;
                }
                Ok(None) => release(n)?,
                Err(error) => {
                    // Startup may have failed before reaping. Leave the
                    // questionable slot quarantined; do not discard live peers.
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub(super) fn has(&self, kind: Source) -> bool {
        self.devices.iter().flatten().any(|d| d.source == kind)
    }

    fn live_indices(&self) -> impl Iterator<Item = usize> + '_ {
        (self.first..self.first + MAX)
            .map(|n| n % MAX)
            .filter(|&n| self.devices[n].is_some())
    }

    pub(super) fn sources(&self, out: &mut [u64; MAX]) -> usize {
        let mut count = 0;
        for i in self.live_indices() {
            out[count] = slot(i, EVENTS);
            count += 1;
        }
        count
    }

    pub(super) fn handle(&mut self, index: usize, event: WaitEvent) -> Option<(Source, Event)> {
        let i = self.live_indices().nth(index)?;
        self.first = (i + 1) % MAX;
        self.handle_device(i, event)
    }

    fn handle_device(&mut self, i: usize, event: WaitEvent) -> Option<(Source, Event)> {
        let old = self.devices[i]?;
        let ev = match event.kind {
            WAIT_MESSAGE => match old.source.decode(&event.message) {
                Ok(ev) => ev,
                // Losing a transition must not leave stale held state.
                Err(_) => Event::Reset,
            },
            WAIT_ENDPOINT_CLOSED => {
                self.devices[i] = None;
                let result = self.replace(i, old);
                if let Err(error) = result {
                    ruzt_runtime::debug_print(format_args!(
                        "rootsrv: input slot quarantined after recovery error: {error:?}\n"
                    ));
                } else if self.devices[i].is_some() {
                    super::write_line("rootsrv: input service restarted with fresh endpoints");
                } else {
                    super::write_line(
                        "rootsrv: input source offline; no further retries this boot",
                    );
                }
                Event::Reset
            }
            _ => return None,
        };
        Some((old.source, ev))
    }

    fn replace(&mut self, i: usize, old: Input) -> Result<(), ErrorCode> {
        retire(i)?;
        if old.replacements > 0 {
            match spawn(i)? {
                Some(source) if source == old.source => {
                    self.devices[i] = Some(Input {
                        source,
                        replacements: old.replacements - 1,
                    });
                    return Ok(());
                }
                Some(_) => disconnect(i)?,
                None => {}
            }
        }
        release(i)
    }

    #[cfg(feature = "qemu-input-test")]
    pub(super) fn verify(&mut self) -> Result<(), ErrorCode> {
        assert!(self.has(Source::Keyboard) && self.has(Source::Pointer));
        self.verify_restart()
    }

    #[cfg(feature = "qemu-input-test")]
    fn verify_restart(&mut self) -> Result<(), ErrorCode> {
        let i = self
            .devices
            .iter()
            .position(|k| k.is_some_and(|d| d.source == Source::Keyboard))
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
            self.handle_device(i, event),
            Some((Source::Keyboard, Event::Reset))
        );
        assert!(self.has(Source::Keyboard));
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
            self.handle_device(i, closed),
            Some((Source::Keyboard, Event::Reset))
        );
        assert!(self.has(Source::Keyboard));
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
    disconnect(i)?;
    Ok(None)
}

fn disconnect(i: usize) -> Result<(), ErrorCode> {
    for k in [CONTROL, EVENTS, DEVICE] {
        ruzt_ipc::revoke(slot(i, k))?;
    }
    retire(i)
}

fn release(i: usize) -> Result<(), ErrorCode> {
    ruzt_ipc::delete(slot(i, MEMORY))?;
    ruzt_ipc::delete(slot(i, DEVICE))
}

// This is a boot diagnostic with no layout, text entry, or desktop policy.
// Only designated diagnostic gestures trigger serial markers; normal typed
// input is never mirrored to debug output.
#[derive(Default)]
pub(super) struct Probe {
    space_down: bool,
    primary_down: bool,
    pointer_seen: bool,
}

impl Probe {
    pub(super) fn accept(
        &mut self,
        source: Source,
        ev: Event,
        tile: &mut Option<super::tile::Tile>,
    ) {
        use ruzt_abi::input::KeyState;
        let toggle = match (source, ev) {
            (Source::Keyboard, Event::Reset) => {
                self.space_down = false;
                None
            }
            (Source::Pointer, Event::Reset) => {
                self.primary_down = false;
                self.pointer_seen = false;
                None
            }
            (
                Source::Keyboard,
                Event::Key {
                    code: 57,
                    state: KeyState::Pressed,
                },
            ) if !self.space_down => {
                self.space_down = true;
                Some("rootsrv: native Space diagnostic activated")
            }
            (
                Source::Keyboard,
                Event::Key {
                    code: 57,
                    state: KeyState::Released,
                },
            ) => {
                self.space_down = false;
                None
            }
            (Source::Pointer, Event::Motion { dx, dy })
                if (dx != 0 || dy != 0) && !self.pointer_seen =>
            {
                self.pointer_seen = true;
                super::write_line("rootsrv: native pointer motion received");
                None
            }
            (
                Source::Pointer,
                Event::Button {
                    code: 0x110,
                    pressed: true,
                },
            ) if !self.primary_down => {
                self.primary_down = true;
                Some("rootsrv: native primary-button diagnostic activated")
            }
            (
                Source::Pointer,
                Event::Button {
                    code: 0x110,
                    pressed: false,
                },
            ) => {
                self.primary_down = false;
                None
            }
            _ => None,
        };
        if let Some(marker) = toggle {
            if let Some(tile) = tile {
                tile.toggle();
            }
            super::write_line(marker);
        }
    }
}
