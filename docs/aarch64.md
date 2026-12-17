# Native AArch64 kernel bring-up

The supported AArch64 milestone is a **single-CPU QEMU virt EL1 bootstrap**.
It is not a port of the shared scheduler, ELF process loader or capability
services. The maintained kernel for those remains x86-64. The fixed test
platform is `cortex-a57`, one CPU, 128 MiB, GICv3, and nonsecure `virt` with
virtualization disabled. It loads a static ELF, not a Linux kernel Image or
a UEFI program. The QEMU ELF layout places the FDT at the start of RAM;
the bootstrap leaves a 1 MiB window before the executable at
`0x4010_0000`. It validates the FDT header, table bounds and root-bus structure
before selecting RAM, PL011, GICv3 and the virtual timer's PPI. It does not
yet construct an allocator from the FDT or parse nested bus address
translations. No in-use FDT data are needed after enabling translation.

The assembly entry installs a private aligned stack and exception vectors,
then enters freestanding Rust. Bootstrap translation maps only the text,
read-only data, writable data/stack, one PL011 Device page, and the three GICv3 Device register pages used by the bootstrap. Text is
read-only/executable at EL1; other pages are execute-never; mappings grant no
EL0 access. Architectural translations check samples of those permissions and
unmapped pages without dereferencing invalid addresses. The guest prints
through PL011 after enabling translation, verifies a designated AArch64
`BRK` resumes from its handler, and then receives two successive one-shot
virtual timer IRQs through GICv3. The IRQ vector saves the interrupted integer
registers, clears the timer source before ending the interrupt, and returns
to EL1. Two cooperative kernel continuations switch between private stacks
twice using the HAL's AAPCS64 soft-float switch, without a scheduler or address
space change. The guest requests clean PSCI power-off. Unexpected exceptions stop
with syndrome/address diagnostics where UART is reachable. This does not
implement SPI routing, a scheduler trap frame or EL0 syscalls.

## Verify

With the pinned toolchain, GNU `timeout`, and QEMU's AArch64 system emulator:

```sh
cargo build --locked -p boot-aarch64 --target aarch64-unknown-none-softfloat
cargo test --locked -p boot-aarch64 --test qemu_boot -- --ignored --nocapture
```

Set `QEMU_SYSTEM_AARCH64` to an absolute emulator path if it is not on
`PATH`. The test verifies ordered guest markers and a successful power-off;
a host build of `boot-aarch64` is not runtime evidence. Use Rust's built-in
`aarch64-unknown-none-softfloat` target, not the legacy custom JSON.

## Next kernel checkpoints

1. Separate architecture-neutral capability/IPC code from x86-specific
   layout, boot, interrupt and switching code. Give the ARM bootstrap an
   architecture-specific entry in the maintained kernel rather than duplicating
   the kernel. Extend the checked FDT discovery to normalize reserved regions,
   reserve the loaded artifact and establish allocator-backed mappings.
2. Promote the verified single-CPU timer and GICv3 IRQ path into reusable HAL
   components. Implement portable exception frames, EL0/EL1 transitions, SPI
   routing and thread switching; verify fault containment and syscall return.
3. Add user address spaces, per-thread context, the native syscall register ABI
   and gated program loading. Run independent ring-3 tasks and the existing
   capability IPC, timed wait, isolation and resource-reclaim scenarios on EL0.
4. Enable PSCI secondary CPU bring-up, local interrupts, cross-CPU scheduler
   wakeups and TLB invalidation, and test context migration. Keep user FP/SIMD
   disabled until ARM ownership, exception and migration handling are verified.
5. Carry VirtIO block, input and display onto a reviewed ARM device/DMA model
   and rerun persistent storage and native device recovery fixtures. Test
   portability to additional firmware or hardware separately. UEFI, arbitrary
   devices and production deployment are outside this bootstrap.

Reference: [QEMU Arm virt platform and boot memory contract](https://www.qemu.org/docs/master/system/arm/virt.html).
