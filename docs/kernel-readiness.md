# Kernel readiness before a desktop

A green baseline is a checkpoint, not completion. No compositor, window
manager, or graphical shell belongs in this milestone.

## Acceptance gates

1. **Ordinary x86-64 boot.** Rebuild uninstrumented debug and optimized
   packages. Boot BIOS and UEFI in clean QEMU guests. Verify the ring-3
   service path, input and graceful host-side shutdown. Preserve existing
   host, scheduler, VM, IRQ, DMA, service-replacement and KVM/CET regressions.
2. **Real device services.** On a guest with attached VirtIO devices, the
   ordinary supervisor discovers and activates the independent drivers with
   scoped capabilities. Verify GPU scanout and keyboard/pointer input,
   coexistence and fallback. Verify bounded failures, revoke stale authority,
   and only reclaim DMA after the old owner can no longer use it. Dedicated
   fixture flags may add observations or faults, but cannot be the only way
   to start the production services.
3. **Encrypted storage in a guest.** Provision a disposable disk using real
   entropy and a separately trusted freshness anchor. Demonstrate measured
   boot and working unlock/recovery with the intended key custody policy.
   Check wrong credentials, modified metadata, interrupted saves, reboot,
   same-boot service recovery and stale grants. Require correct committed
   multi-object state; never substitute an unauthenticated or plaintext
   mount. Host cryptographic and checkpoint fixtures are prerequisites,
   not proof of encrypted guest storage.
4. **Architecture-specific proof.** AArch64 milestones begin with a real
   QEMU boot, then exception and timer delivery, memory protections, and a
   user task with an operational syscall/capability boundary. Document
   feature parity individually instead of treating an ELF build or a
   message on UART as a finished port.
5. **Evidence and unsupported hardware.** Report exact revision, host and
   emulator, successful checks, negative paths and genuine blockers.
   Emulated hardware or emulated TPM does not establish physical-machine
   support. Physical verification must use an explicitly authorized
   disposable device or disk, never a user's active system disk.

See [the existing foundations](pre-desktop.md), [test entry points](x86-kernel-verification.md),
[sealed record design](storage-sealing.md), and [checkpoint prototype](sealed-checkpoint.md).

## Scope of the supported milestone

The x86-64 desktop foundation is the native Q35 virtual machine: ordinary
BIOS/UEFI boot, isolated storage/input/display services, CPU and capability
isolation, and opt-in measured encrypted storage. Supervised storage is
separate from the default volatile boot. The frozen kernel tests verify
software scanout and input events, not a compositor, GPU acceleration,
or a desktop session.

AArch64 QEMU virt is a deliberately smaller kernel backend with real EL0
execution, timer and notification lifecycle, firmware-aware frame placement,
scrubbed task-frame reuse, and secondary CPU/IPI bring-up. It does not yet
provide a general dynamic page-table allocator, the full x86 user ABI,
secondary-CPU process scheduling/remote TLB shootdown, or the native
VirtIO/storage stack. See [the AArch64 capability and test scope](aarch64.md).

Use the local verification commands from the repository root:

```sh
cargo fmt --all -- --check
tools/verify-x86-kernel.sh --cet --tpm --signed-tpm
tools/verify-aarch64-kernel.sh
```

Opt into the x86 verification command's hardware-assisted and TPM fixtures only with the
[listed dependencies](x86-kernel-verification.md). Those storage checks use
disposable images and a private software TPM. They do not claim physical
firmware compatibility, TPM transport protection against a hostile host,
physical power-loss guarantees, or a user-facing installer or credential UI.
