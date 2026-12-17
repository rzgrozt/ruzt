# Native keyboard and relative-pointer foundation (x86-64 QEMU)

This is a boot input service, not a desktop environment. Ordinary rootsrv
discovers modern PCI keyboard and relative-pointer devices when available.
In QEMU, pass `--virtio-input` to the boot launcher to attach a keyboard and
mouse on Q35 with VT-d DMA translation and interrupt remapping. It never
opens a host input device. The launcher without this option still uses PS/2.
If a native keyboard is absent or cannot start, rootsrv falls back to PS/2.
When native keyboard input is available, the supervisor drains PS/2 without
dispatching a duplicate action.

## Ownership and delivery

The supervisor accepts one modern PCI keyboard and one relative pointer.
Each accepted function runs a separate Rust `virtioinputd` process. Its only startup grants are a receive-only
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
endpoints and cannot replay pre-exit input. The ordinary supervisor allows
one replacement per source per boot. It retains a quarantined lease on
failed reap rather than giving a live instance's resources to a replacement.
The wait list includes input, console, and device/service lifecycle sources.
Only the existing boot-tile diagnostic reacts to Space or a primary click;
the normal driver does not record arbitrary key events or pointer coordinates.
The fault-injection fixture traces only its synthetic events.

## Verification

Run from the workspace with its pinned Rust toolchain, Linux QEMU, and
`x86_64-unknown-none` prerequisites:

```sh
cargo test --locked -p ruzt-abi -p ruzt-virtio
cargo test --locked -p boot-x86_64 --test boot_test \
  test_isolated_keyboard_and_pointer_deliver_after_a_driver_restart
cargo test --locked -p boot-x86_64 --test boot_test \
  test_normal_input_routes_native_devices_and_preserves_ps2_fallback
```

The normal-image test builds the kernel and services without fixture features.
BIOS and UEFI exercise actual QEMU keyboard and mouse devices alongside the
Rust VirtIO GPU and filesystem services. PS/2 remains usable when native
keyboard initialization fails or the device is absent.

The fault-injection guest discovers the pointer before the keyboard. It checks that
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
