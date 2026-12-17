#![no_std]
#![no_main]
#![deny(unsafe_code)]
use ruzt_abi::{display, ErrorCode, IpcMessage, FRAME_BYTES};
use ruzt_driver_sdk::virtio::{open, IRQ};
use ruzt_runtime::{debug_print, runtime_init, syscall};
use ruzt_virtio::{
    gpu::{Gpu, Rect, DMA_BITS},
    transport::Error,
};

const SHARED: u64 = 9;

#[no_mangle]
#[allow(unsafe_code, reason = "one exported runtime entry point")]
pub extern "C" fn _start() -> ! {
    runtime_init(main)
}

fn deadline() -> u64 {
    syscall::monotonic_ns()
        .expect("display clock")
        .saturating_add(5_000_000_000)
}

fn wait_for_irq(deadline: u64) -> Result<(), Error> {
    if syscall::monotonic_ns().map_err(|_| Error::Transport)? >= deadline {
        return Err(Error::Failed);
    }
    match ruzt_ipc::wait_any_until(&[IRQ], deadline) {
        Ok(_) => ruzt_driver_sdk::acknowledge_irq(IRQ).map_err(|_| Error::Transport),
        Err(_) => Err(Error::Failed),
    }
}

fn union(a: Option<Rect>, b: Rect) -> Rect {
    let Some(a) = a else {
        return b;
    };
    // Both rectangles were accepted against the same bounded scanout.
    let x = a.x.min(b.x);
    let y = a.y.min(b.y);
    Rect {
        x,
        y,
        width: (a.x + a.width).max(b.x + b.width) - x,
        height: (a.y + a.height).max(b.y + b.height) - y,
    }
}

fn main() -> ! {
    let mounted = (|| {
        let (t, d) = open(display::DEVICE, display::MEMORY, 16, DMA_BITS, 16)?;
        let end = deadline();
        let mut screen = Gpu::new(t, d)?.activate(|| wait_for_irq(end))?;
        let mode = screen.mode();
        // The kernel zeroes the new arena. Present a known blank frame
        // before advertising readiness, never the firmware framebuffer.
        let end = deadline();
        screen.present(mode.bounds(), || wait_for_irq(end))?;
        Ok::<_, Error>(screen)
    })();
    let mut screen = mounted.unwrap_or_else(|error| {
        debug_print(format_args!(
            "virtiogpud: scanout initialization refused: {error:?}\n"
        ));
        syscall::exit(1)
    });
    let mode = screen.mode();
    debug_print(format_args!(
        "virtiogpud: isolated 2D scanout {} at {}x{}\n",
        mode.scanout, mode.width, mode.height
    ));
    let mut damage = None;
    let mut attached = false;
    loop {
        let mut m = IpcMessage::default();
        ruzt_ipc::recv_with_caps(display::REQUEST, &mut m, SHARED, u8::from(!attached))
            .expect("receive display request");
        #[cfg(feature = "qemu-restart-test")]
        if m.label == display::TEST_STALL_THEN_EXIT
            && m.length == 0
            && m.flags == 0
            && m.cap_count == 0
        {
            let end = syscall::monotonic_ns()
                .expect("test stall clock")
                .saturating_add(1_000_000_000);
            syscall::sleep_until(end).expect("test driver stall");
            syscall::exit(23);
        }
        let no_operands = m.length == 0 && m.flags == 0 && m.cap_count == 0;
        let response = if m.cap_count != 0 {
            let valid = !attached
                && m.label == display::ATTACH
                && m.length == 0
                && m.flags == 0
                && m.cap_count == 1
                && ruzt_ipc::read_frame(SHARED, 0, &mut [0u8; 1]).is_ok();
            if valid {
                attached = true;
            } else {
                ruzt_ipc::delete(SHARED).expect("discard invalid display frame");
            }
            display::result(valid)
        } else if no_operands && m.label == display::GEOMETRY {
            display::geometry(mode.width, mode.height)
        } else if no_operands && m.label == display::PRESENT && attached {
            if let Some(r) = damage.take() {
                let end = deadline();
                screen
                    .present(r, || wait_for_irq(end))
                    .expect("fenced display transfer and flush");
            }
            display::result(true)
        } else if let Some(r) = display::Region::decode(&m).filter(|_| attached) {
            let mut bytes = [0; FRAME_BYTES];
            let bytes = &mut bytes[..r.bytes().unwrap()];
            let rect = Rect {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
            };
            let success =
                ruzt_ipc::read_frame(SHARED, 0, bytes).is_ok() && screen.stage(rect, bytes).is_ok();
            if success {
                damage = Some(union(damage, rect));
            }
            display::result(success)
        } else {
            display::result(false)
        };
        // A lost client must not pin the GPU forever waiting to send a reply.
        match ruzt_ipc::send_until(display::REPLY, &response, deadline()) {
            Ok(()) => {}
            Err(ErrorCode::TimedOut | ErrorCode::NotFound) => syscall::exit(24),
            Err(err) => panic!("display response: {err:?}"),
        }
    }
}
