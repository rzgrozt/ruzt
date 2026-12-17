//! One process per keyboard or relative pointer; owns one requester, one IRQ,
//! one 4 KiB pinned arena and a private supervisor channel pair. No port I/O,
//! PCI enumeration, peer input authority or driver-wide control is granted.
#![no_std]
#![no_main]
#![deny(unsafe_code)]
use ruzt_abi::{
    input::{self},
    IpcMessage, WAIT_ENDPOINT_CLOSED, WAIT_IRQ, WAIT_MESSAGE,
};
use ruzt_driver_sdk::virtio::{open, PciTransport, IRQ};
use ruzt_virtio::{
    input::{classify, Queue, Raw, Reports, SIZE},
    transport::{Error, Transport},
};
#[no_mangle]
#[allow(
    unsafe_code,
    reason = "the executable exports exactly one runtime entry point"
)]
pub extern "C" fn _start() -> ! {
    ruzt_runtime::runtime_init(main)
}

fn bitmap(io: &mut PciTransport, kind: u8) -> Result<[u8; 128], Error> {
    // Selection is private to this process. Reject a changing or oversized
    // bitmap; padding beyond its advertised size means "not supported".
    for _ in 0..8 {
        io.config_write8(0, 0x11)?;
        io.config_write8(1, kind)?;
        let generation = io.read8(21)?;
        let size = usize::from(io.config_read8(2)?);
        let mut bits = [0u8; 128];
        let selected = bits.get_mut(..size).ok_or(Error::Bounds)?;
        for (index, byte) in selected.iter_mut().enumerate() {
            *byte = io.config_read8(8 + index as u64)?;
        }
        if io.read8(21)? == generation {
            return Ok(bits);
        }
    }
    Err(Error::Device)
}

const DELIVERY_NS: u64 = 1_000_000_000;
fn deadline(after: u64) -> u64 {
    ruzt_runtime::syscall::monotonic_ns()
        .expect("input monotonic clock")
        .saturating_add(after)
}
fn deliver(message: &IpcMessage, limit: u64) {
    // Timeout withdraws any undelivered packet. Never continue after losing a
    // transition: the supervisor learns of exit out-of-band and resets this
    // source. A reader might already have consumed a prefix of the report.
    match ruzt_ipc::send_until(input::EVENTS, message, limit) {
        Ok(()) => {}
        Err(ruzt_abi::ErrorCode::TimedOut) => ruzt_runtime::syscall::exit(input::STALLED_CONSUMER),
        Err(_) => ruzt_runtime::syscall::exit(22),
    }
}
fn main() -> ! {
    #[cfg(feature = "qemu-restart-test")]
    {
        use ruzt_abi::{ErrorCode, PciAddress};
        // Startup grants are directional and do not confer enumeration. Run
        // these checks inside the unprivileged driver, not only in rootsrv.
        assert_eq!(
            ruzt_ipc::send_until(input::CONTROL, &IpcMessage::default(), 0),
            Err(ErrorCode::CapRightsViolation)
        );
        assert_eq!(
            ruzt_ipc::wait_any_until(&[input::EVENTS], 0).unwrap_err(),
            ErrorCode::CapRightsViolation
        );
        assert_eq!(
            ruzt_driver_sdk::read_pci_config(input::DEVICE, PciAddress::from_bits(0), 0),
            Err(ErrorCode::InvalidCap)
        );
    }
    let (mut io, dma) =
        open(input::DEVICE, input::MEMORY, 18, 12, 136).expect("map exclusive input device");
    let keys = bitmap(&mut io, 1).expect("read input key capability bitmap");
    let relative = bitmap(&mut io, 2).expect("read input relative-axis capability bitmap");
    let Some(source) = classify(&keys, &relative) else {
        ruzt_runtime::syscall::exit(20)
    };
    let mut q = Queue::new(io, dma).expect("initialize input event queue");
    let mut reports = Reports::new(source);
    deliver(&source.ready(), deadline(5_000_000_000));
    loop {
        let w =
            ruzt_ipc::wait_any(&[input::CONTROL, IRQ]).expect("wait for input IRQ or supervisor");
        match w.kind {
            WAIT_IRQ => {
                // Re-arm first: a completion between the snapshot and the next
                // wait will latch another interrupt. Bound work per IRQ.
                ruzt_driver_sdk::acknowledge_irq(IRQ).expect("rearm input MSI-X");
                let mut events = [Raw::default(); SIZE];
                let n = q.drain(&mut events).expect("validate input completions");
                let limit = deadline(DELIVERY_NS);
                for &r in &events[..n] {
                    reports.accept(r, |e| deliver(&e.message(), limit));
                }
            }
            WAIT_MESSAGE => {
                #[cfg(feature = "qemu-restart-test")]
                if w.message.label == input::TEST_EXIT
                    && w.message.cap_count == 0
                    && w.message.length == 0
                    && w.message.flags == 0
                {
                    ruzt_runtime::syscall::exit(23);
                }
                deliver(
                    &IpcMessage {
                        label: input::BAD_REQUEST,
                        ..IpcMessage::default()
                    },
                    deadline(DELIVERY_NS),
                );
            }
            WAIT_ENDPOINT_CLOSED => ruzt_runtime::syscall::exit(0),
            _ => panic!("unexpected input wait"),
        }
    }
}
