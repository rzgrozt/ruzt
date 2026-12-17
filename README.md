# Ruzt

Ruzt is an experimental operating system built around a Rust microkernel. Drivers and filesystems run as separate user processes. They get only the capabilities they need: for example, a client can access a folder without getting access to the disk that holds it.

**Try it today:** boot the x86-64 kernel in QEMU and use the keyboard to change the on-screen status tile. Ruzt has the foundations for a desktop, but it does not yet have a desktop environment or an installer. Physical hardware has not been verified.

[First boot](#first-boot-x86-64-in-qemu) · [Local verification](#verify-locally) · [Project documentation](#project-documentation)

## Project status

| Area | What works today |
| --- | --- |
| **x86-64 · primary target** | BIOS and UEFI boot in QEMU. Tests cover isolated user processes, preemption, cross-CPU communication, resource reclamation, and recovery after a service exits or faults. |
| **Display and input** | The default boot uses a firmware framebuffer and PS/2 keyboard. Q35 guests can run isolated [VirtIO 2D display](docs/virtio-gpu.md) and [keyboard and pointer](docs/native-input.md) services. There is no compositor or 3D acceleration. |
| **Storage** | The default filesystem is in memory. [RuztFS v0](docs/ruztfs-v0.md) is an opt-in, unencrypted development volume. Experimental [RuztFS v1](docs/ruztfs-v1.md) tests with signed UEFI and a software TPM verify interrupted-write recovery, remounting without reboot, and rejection of older disk images. There is no production unlock interface. |
| **AArch64 · experimental** | [QEMU virt](docs/aarch64.md) runs isolated user-mode tasks. Tests cover timer preemption, notifications, safe reuse of memory frames, and secondary CPU startup. The port does not yet have the full x86-64 userspace ABI, multi-CPU process scheduling, or native VirtIO storage. |

## First boot: x86-64 in QEMU

On Linux, install rustup, `qemu-system-x86_64` with the GTK display backend, 4 MiB OVMF firmware, and GNU tar. The repository [pins the Rust toolchain, components, and targets](rust-toolchain.toml). This quick start uses UEFI; the BIOS path is covered by the local verifier. From the repository root:

```sh
(cd servers && cargo build --locked --target x86_64-unknown-none \
  -p rootsrv -p consoled -p pcid -p virtioblkd -p filesrv -p virtiogpud -p virtioinputd)
(cd kernel/ruzt-kernel && cargo build --locked)
# Set these to the matching OVMF files on your distro.
OVMF_CODE=/usr/share/edk2/x64/OVMF_CODE.4m.fd
OVMF_VARS=/usr/share/edk2/x64/OVMF_VARS.4m.fd
cargo run --locked -p boot-x86_64 -- --uefi "$OVMF_CODE" "$OVMF_VARS"
```

QEMU opens a window and prints serial diagnostics to your terminal. Focus the window and press **Space** to toggle the top-right tile between blue and mint. No data disk is needed. Close the window to stop the guest.

Add `--headless` at the end of the launch command for a terminal-only boot, or add `--virtio-gpu --virtio-input` to try the native device services. The VirtIO display starts blank and is separate from the firmware tile.

## Verify locally

Run from the repository root. The x86-64 suite also needs SeaBIOS, GNU binutils (`strip`), and GNU `timeout`. The AArch64 suite needs `qemu-system-aarch64`.

```sh
tools/verify-x86-kernel.sh       # host checks, bare-metal builds, BIOS and UEFI
tools/verify-aarch64-kernel.sh   # AArch64 host checks, lint, and QEMU virt
```

KVM/CET and measured-storage checks are opt-in. With the [KVM and TPM prerequisites](docs/x86-kernel-verification.md) and [UEFI signing tools](docs/authenticated-uefi.md) installed:

```sh
tools/verify-x86-kernel.sh --cet --tpm --signed-tpm
```

The TPM checks use disposable disk images and a private software TPM. They do not establish physical firmware compatibility or durability on a real disk.

## Project documentation

- [Kernel readiness](docs/kernel-readiness.md): acceptance criteria and the limits of the current milestone.
- [Project philosophy](PHILOSOPHY.md): why Ruzt uses explicit authority and runs services outside the kernel.
- [Technical design report](Ruzt_Technical_Design_Report.md): architecture and roadmap, including features not yet implemented.
