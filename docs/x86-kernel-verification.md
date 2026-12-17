# Local x86-64 kernel verification

Ruzt currently targets x86-64 in QEMU. A desktop environment is outside
the kernel verification target. A framebuffer screenshot or a service smoke
test is not a claim of desktop support or physical-machine compatibility.

Run the suite from a fresh checkout with the pinned Rust toolchain, QEMU,
SeaBIOS, 4 MiB OVMF, GNU binutils (strip), tar, and timeout:

```sh
tools/verify-x86-kernel.sh
```

Use `--cet` only when KVM is available and QEMU can expose both supervisor
indirect branch tracking and user shadow stacks from the host CPU. An omitted
or unsupported hardware test is not a pass. Use `--tpm` for virtual TPM
transport, measured BIOS boot, two-factor unlock, explicit offline recovery
at the trust boundary, and native encrypted filesystem commit/reboot/rollback
and controlled same-boot remount after an ambiguous client reply. This option
requires swtpm, tpm2-tools, GNU strip and OVMF. Use `--signed-tpm` for the
additional measured Secure Boot storage fixtures using PCR4/7/9, including
default services with a detached signed enrollment. See the
[authenticated UEFI](authenticated-uefi.md) page for signing prerequisites,
the standalone firmware negative tests and provisioning limits. All these
fixtures use a disposable TPM and temporary disk images, never a physical
TPM or a real disk. See [RuztFS v1](ruztfs-v1.md) for precise durability scope.

## Verification matrix

| Area | Required evidence |
| --- | --- |
| Boot and host checks | Host tests, a bare-metal image, BIOS boot and UEFI boot. AArch64 is still a separate, incomplete port. |
| Scheduling and memory | Secondary CPUs, cross-CPU IPC, preemption, timeout and wakeup, page-table isolation, memory and capability reclamation. |
| Failure recovery | User-process exit and fault; surviving peers, revoked handles, restored service, and recovered resource budgets. |
| Interrupts and device grants | ISA and PCI IRQ paths, DMA isolation and reclamation, actual VirtIO requests, valid and revoked grants. |
| Storage | Native file authority, persisted bytes and identities across reboot, interrupted commits, nondestructive read-only inspection. Plaintext development images do not meet encrypted user-data acceptance. |
| Input and output | Compare actual QEMU surface pixels and keyboard/pointer events and verify that the hardware service can restart. Does not imply a desktop shell, window compositor, or accelerated renderer. |
| CPU hardening | Run CET checks independently on KVM when both required features are exposed. A TCG run is not evidence of hardware CET support. |

Report the exact revision, host/QEMU versions, fixtures selected, test failures
and skips, and whether a result was compile-only or observed in a guest.
