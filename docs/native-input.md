# Native keyboard and relative-pointer foundation (x86-64 QEMU)

This is a seat input service, not a desktop environment. The normal boot
launcher and its PS/2 diagnostic remain unchanged. The focused fixture adds
modern `virtio-keyboard-pci` and `virtio-mouse-pci` to the Q35 machine with
VT-d DMA translation and interrupt remapping; it never opens a host input
device.

## Ownership and delivery

The supervisor discovers up to two modern PCI input functions and starts one
`virtioinputd` process per function. Its only startup grants are a receive-only
control endpoint, a private send-only event endpoint, its PCI function, and
a memory budget. Each process binds one 4 KiB DMA arena and one MSI-X vector.
The keyboard does not receive pointer authority or vice versa.

Each event descriptor accepts exactly eight device-written bytes. The driver
bounds the used-index advance, verifies each completed ID, length and batch
uniqueness, and copies the events before publishing recycled descriptors.
A malformed completion stops the driver; the kernel tears down its DMA lease.
Partial reports remain private until `SYN_REPORT`. `SYN_DROPPED` and full
report buffers discard the entire affected report and emit one source reset.
Only synchronized, typed events cross the endpoint. The receiver uses the
endpoint and established source type, not a self-reported sender field.

The native wire format is in `ruzt_abi::input`: physical key transitions
(with repeat), relative X/Y motion, mouse buttons and vertical wheel detents.
A reset tells the consumer to clear held state from **that source only**.
Delivery uses one absolute one-second deadline per drained event batch. A
stalled consumer makes the affected driver exit rather than silently dropping
a key-up. The supervisor observes endpoint closure, confirms process exit,
reclaims resources and returns a source reset; it never reuses a live
instance's budget after a readiness timeout. A replacement starts with new
endpoints and cannot replay pre-exit input.
No raw keystrokes are logged by the normal driver; the fixture logs the
synthetic events solely to assert guest-side delivery.

## Verification

Run from the workspace with its pinned Rust toolchain, Linux QEMU, and
`x86_64-unknown-none` prerequisites:

```sh
cargo test --locked -p ruzt-abi -p ruzt-virtio
cargo test --locked -p boot-x86_64 --test boot_test \
  test_isolated_keyboard_and_pointer_deliver_after_a_driver_restart
```

The guest discovers the pointer before the keyboard. The fixture checks that
a driver cannot send control, receive its event stream, or enumerate PCI; that
a malformed control message is not an input event; and that an alias to an
exited driver's control endpoint cannot command its replacement. It also
keeps the consumer alive but stops reading while QEMU sends a real key:
the driver must withdraw the message, exit with its stall status, and the
keyboard alone must be reset and replaced. The host then
injects a Space press/release, (+11, −7) motion and a left-button press/release.
Success requires guest events from the replacement keyboard and original mouse.

This does not test physical hardware, multitouch, hotplug, absolute devices,
keyboard layouts/IME, LEDs, lock-screen policy, or application focus. This
stage assumes one consuming supervisor. Backpressure is bounded by the device
queue and one report, not a guarantee of lossless input under arbitrary load.
