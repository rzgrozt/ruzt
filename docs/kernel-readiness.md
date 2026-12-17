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
