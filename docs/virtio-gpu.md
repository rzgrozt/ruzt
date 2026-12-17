# Isolated 2D display service

`virtiogpud` drives queue zero of a modern VirtIO GPU PCI function in its own
x86-64 process. This is a display primitive for future clients, not a desktop,
window system or accelerated graphics stack. The boot framebuffer remains a separate fallback. Normal rootsrv discovers the
GPU only when a matching PCI function is attached; the launcher does not attach
it unless requested.

## Startup and authority

The supervisor supplies four grants: a receive endpoint, a send endpoint, the
exclusive read/write device lease, and a writable Untyped budget. The service
requires VT-d-backed DMA translation and remapped MSI-X; it does not fall back
to unrestricted DMA. It negotiates no optional 3D or blob features. Queue
metadata, commands and a single 2D resource share the driver's private 2 MiB
DMA arena. Only the display service maps it.

The driver asks the device for display information, chooses the first enabled
scanout with nonzero dimensions, and caps its resource at 800×600 to fit the
fixed budget. It uses B8G8R8X8 pixels. Resolution hotplug, multiple active
outputs, hardware cursors, acceleration and physical hardware are not covered.

## Optional hardware launch

Build the ordinary root server and drivers listed by the launcher. Use
`cargo run --locked -p boot-x86_64 -- --virtio-gpu` to attach the
software-rendered scanout alongside firmware VGA. Add `--headless` for serial
diagnostics without a host window, or `--uefi CODE VARS` for OVMF.
`--virtio-gpu`, `--virtio-input` and `--data-disk` can coexist on Q35: each
function has a distinct slot, and the launcher creates one VT-d controller.

The normal service commits a black frame before reporting scanout readiness;
nothing from the fallback framebuffer or a previous instance is imported.
Rootsrv watches process status rather than guessing that an RPC timeout means
exit. It attempts at most one replacement with fresh grants, then retires the
optional GPU and continues operating the fallback.

## Native client contract

The protocol is defined in `ruzt_abi::display`. It is for one authorized
consumer; do not hand the raw endpoints to multiple unrelated applications.

1. `GEOMETRY` returns width and height as little-endian u32 values.
2. `ATTACH` grants the driver read access to exactly one client frame. The
   frame is ordinary CPU memory. Never grant a DMA handle to the client.
3. Put tightly packed B,G,R,X bytes in the staging frame and send `WRITE`
   with a `Region { x, y, width, height }`. No single rectangle can exceed
   the 4 KiB frame, be empty, overflow or cross the scanout bounds.
   Split larger updates into rectangles. A successful response means those
   bytes have been copied; the client may now repurpose the frame.
4. `PRESENT` transfers and flushes the union of staged rectangles. A successful
   reply follows both matching device fence completions. It does **not** imply
   that a human has seen a frame or guarantee a particular refresh rate.

A malformed completion, transport error or IRQ deadline stops the driver.
The supervisor bounds the entire request (send and reply share one monotonic
deadline). A timeout does not prove exit, or whether a submitted batch reached
the display. It poisons this client session; do not retry or touch the staging
page. Recovery polls kernel process status and returns `WouldBlock` if the
old instance is still alive. Once its exit is confirmed, revoke descendants, allocate
new endpoints, start the replacement and grant the staging frame again. Query
the mode and redraw the entire intended scene. Do not equate a new service
with the old one's resource or assume an incomplete frame was presented.
The supervisor fixture implements this sequence in `rootsrv::display_service`.

## Verification

From the repository root, with the project's pinned toolchain:

```sh
cargo test --locked -p ruzt-abi -p ruzt-virtio --lib
cargo test --locked -p boot-x86_64 --test boot_test \
  virtio_gpu -- --nocapture
```

The BIOS and UEFI tests include unmodified service binaries as well as the
separate fixtures with device fault hooks. An ordinary guest also rejects a
GPU without platform DMA translation and keeps PS/2 input working after both
optional driver instances are reaped.

The Q35 GPU replacement fixture keeps the firmware VGA console separate from the VirtIO GPU.
It uses QEMU's named display head for the two pixel captures, not serial
messages or a screenshot of the boot VGA tile. On the replacement it checks
the previous endpoint no longer works and old pixels do not remain in the new
scanout. It also exercises a stalled live driver, an expired RPC, unchanged
staging data and refusal to reclaim the live device. The fixture-only driver exit command is absent from production builds.

Protocol reference: [VirtIO 1.2, §5.7 GPU device](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html).
