//! One process per keyboard or relative pointer; owns one requester, one IRQ,
//! one 4 KiB pinned arena and a private supervisor channel pair. No port I/O,
//! PCI enumeration, peer input authority or driver-wide control is granted.
#![no_std]
#![no_main]
#![deny(unsafe_code)]
use ruzt_abi::{
    input::{self, Source},
    IpcMessage, WAIT_ENDPOINT_CLOSED, WAIT_IRQ, WAIT_MESSAGE,
};
use ruzt_driver_sdk::virtio::{open, PciTransport, IRQ};
use ruzt_virtio::{
    input::{Queue, Raw, Reports, SIZE},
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

fn supports(io: &mut PciTransport, kind: u8, code: u16) -> Result<bool, Error> {
    // Selection is private to our requester. A generation change invalidates
    // the sampled bitmap; never trust a size larger than the specified union.
    for _ in 0..8 {
        io.config_write8(0, 0x11)?;
        io.config_write8(1, kind)?;
        let gen = io.read8(21)?;
        let size = io.config_read8(2)?;
        if size > 128 {
            return Err(Error::Bounds);
        }
        let byte = code / 8;
        let ok = byte < u16::from(size)
            && (io.config_read8(8 + u64::from(byte))? & (1 << (code % 8))) != 0;
        if io.read8(21)? == gen {
            return Ok(ok);
        }
    }
    Err(Error::Device)
}

fn main() -> ! {
    #[cfg(feature = "qemu-restart-test")]
    {
        use ruzt_abi::{ErrorCode, PciAddress};
        // Startup grants are directional and do not confer enumeration. Run
        // these checks inside the unprivileged driver, not only in rootsrv.
        assert_eq!(
            ruzt_ipc::send(input::CONTROL, &IpcMessage::default()),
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
    let source = if supports(&mut io, 2, 0).unwrap()
        && supports(&mut io, 2, 1).unwrap()
        && supports(&mut io, 1, 0x110).unwrap()
    {
        Source::Pointer
    } else if supports(&mut io, 1, 30).unwrap() && supports(&mut io, 1, 57).unwrap() {
        Source::Keyboard
    } else {
        ruzt_runtime::syscall::exit(20)
    };
    let mut q = Queue::new(io, dma).expect("initialize input event queue");
    let mut reports = Reports::new(source);
    ruzt_ipc::send(input::EVENTS, &source.ready()).expect("announce input service");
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
                for &r in &events[..n] {
                    reports.accept(r, |e| {
                        ruzt_ipc::send(input::EVENTS, &e.message()).expect("deliver input report")
                    });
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
                ruzt_ipc::send(
                    input::EVENTS,
                    &IpcMessage {
                        label: input::BAD_REQUEST,
                        ..IpcMessage::default()
                    },
                )
                .expect("reject invalid input control");
            }
            WAIT_ENDPOINT_CLOSED => ruzt_runtime::syscall::exit(0),
            _ => panic!("unexpected input wait"),
        }
    }
}
