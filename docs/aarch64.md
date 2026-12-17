# Native AArch64 kernel bring-up

The maintained kernel has a **AArch64 QEMU virt backend**.
The firmware entry executable installs the initial assembly state and calls
the `ruzt-kernel` library's AArch64 entry. This is not a port of the shared
scheduler, general ELF process loader or capability services. Those remain
x86-64-only. The fixed test platform is `cortex-a57`, one or two CPUs, 128 MiB, GICv3, and nonsecure `virt` with
virtualization disabled. It loads a static ELF, not a Linux kernel Image or
a UEFI program. The QEMU ELF layout places the FDT at the start of RAM;
the bootstrap leaves a 1 MiB window before the executable at
`0x4010_0000`. It validates the FDT header, table bounds and root-bus structure
before selecting RAM, PL011, GICv3 and the virtual timer's PPI. It retains the
header reservation map and validates static root `reserved-memory` regions.
An architecture-neutral, fixed-capacity ledger coalesces usable ranges,
rounds them inward to complete pages, and excludes reserved pages first
(including partial-page overlaps). The boot/FDT window and the staged ELF
input are additional reservations. QEMU supplies unsorted overlapping FDT
entries and verifies both allocations clear the excluded pages. A second
topology fills the lower usable area so both allocations must also clear
the staging window. This is not a general reclaiming allocator and does
not parse arbitrary nested bus address translations. No in-use FDT data are needed after enabling
translation.

The assembly entry installs a private aligned stack and exception vectors,
then enters freestanding Rust. Bootstrap translation maps only the text,
read-only data, writable data/stack, one PL011 Device page, and three GICv3
Device pages. The supervisor root has no EL0 mappings. Two fixture roots
map copies of the separately built `aarch64-probe` ELF at the same virtual
addresses backed by distinct RAM frames, with independent writable,
non-executable stacks and unmapped guards. The bootstrap masks IRQs while
selecting TTBR0 and flushing local translations. Architectural translation
queries check permissions and physical backing without dereferencing invalid
addresses. The guest prints through PL011 after enabling translation, verifies a designated AArch64
`BRK` resumes from its handler, and then receives two successive one-shot
virtual timer IRQs through GICv3. The IRQ vector saves the interrupted integer
registers, clears the timer source before ending the interrupt, and returns
to EL1. Two cooperative kernel continuations switch between private stacks
twice using the HAL's AAPCS64 soft-float switch, without a scheduler or address
space change. The fixture packages a separate static ARM ELF in a reserved
RAM window. The kernel checks the ELF64 machine, bounded/nonoverlapping
segments, file-backed entry and W^X before copying it and zero-filling BSS.
Each fixture verifies initialized and zeroed data, invokes a private
notification's signal right, and observes denial for its read-only alias,
an invalid slot, and the slot assigned to its peer. Switching between roots
preserves each fixture's own write at the common virtual address. The
fixtures use `SVC #0` (`x8` number, `x0` result), verify an unknown syscall
returns `NotImplemented`, and return to EL1 from both exit and a separate EL0
breakpoint. Notification polling uses the same one-bit pending state and
rights checks as x86-64. The ARM path supports one-source `WaitAnyUntil`
without a capability receive window. It validates both user buffers before
consuming an event, fully initializes the returned native `WaitEvent`, and
reports an empty zero-deadline poll as `TimedOut`. Two signals coalesce into
one event; the previously granted slots are not live after task exit.

A separate bounded trial permits one blocked waiter with an absolute
monotonic deadline. The distinct peer root can signal through a seeded
write grant, keep running until a virtual-timer IRQ wakes the sleeper, or
revoke both derived grants through the seeded parent. Success writes one
event after revalidation in the waiter's root; timeout and revocation
leave the output untouched and report `TimedOut` or `InvalidCap`. This
does not implement general ARM wait queues or arbitrary CNode revocation.

The virtual timer also interrupts a CPU-bound ELF in EL0, saves its frame,
switches to its peer's root, and restores the interrupted task. The fixture
checks the task's known register value and its own data after resumption in
two scenarios: the peer exits normally, then the peer takes a breakpoint
fault. The preemption trial temporarily allows EL0 reads of the virtual
counter. EL0 FP/SIMD stays disabled.

A separate single-CPU teardown trial removes a finished ELF's saved
execution and grant state, switches to the supervisor root, detaches the
retired user leaves and invalidates local translations. It checks that
the old image, guard and stack pages no longer translate. The supervisor
then maps the detached lease in a temporary RW/NX window, verifies the
probe dirtied its own data, and scrubs the entire lease before unmapping
the window and returning frames to a one-slot recycle pool. A new ELF
loads from the reserved read-only handoff into those same physical
frames, synchronizes the instruction cache and publishes a new TTBR0
root. The new process sees zero BSS, initialized image data and a new
notification. The old slots and pending signal are not inherited, and
the original peer retains its own data. No secondary CPU is online
during this trial.

The two-CPU fixture separately brings up the secondary through PSCI on its
own EL1 stack and the permanent kernel root. It selects each CPU's GICv3
redistributor by affinity, exchanges targeted software interrupts in both
directions, and confirms secondary power-off through PSCI affinity state.
The backend accepts at most two CPUs, the HVC PSCI conduit, and the
non-vLPI redistributor layout. The one-CPU fixture skips this step.
No scheduler work or TLB shootdown runs on the secondary.

These bounded trials use static tables and an early RAM carve, not the
shared reclaiming allocator or process scheduler. Runtime page-table
allocation, reusable process slots, arbitrary process creation and
reclamation, general wait queues, endpoint rendezvous, relocations, TLS
and SPI routing are not implemented on AArch64. PSCI powers off the
guest cleanly.

## Verify

Install the pinned Rust toolchain and Clippy, GNU `timeout`, and QEMU's
AArch64 system emulator. From the repository root:

```sh
tools/verify-aarch64-kernel.sh
```

This runs the host parsers, checks the freestanding kernel and both
executables, then boots a real QEMU guest. No cloud CI or physical device
is needed.

Set `QEMU_SYSTEM_AARCH64` to an absolute emulator path if it is not on
`PATH`. The test builds both ELF images, supplies the separate probe to the
guest, and verifies ordered markers and a successful power-off. Do not run
the kernel ELF alone and expect it to find the required probe handoff.
A host build of `boot-aarch64` is not runtime evidence. Use Rust's built-in
`aarch64-unknown-none-softfloat` target, not the legacy custom JSON.

## Next kernel checkpoints

1. Separate architecture-neutral capability/IPC code from x86-specific
   layout, interrupt and switching code. With the architecture-selected kernel
   entry and reserved-aware early frame carve in place, replace the
   boot-only bump allocator with shared reclaimable memory ownership.
   The allocation-free map ledger now feeds ARM frame placement. Give it
   an x86 firmware adapter with the existing BIOS/UEFI gates before changing
   the global allocator. Adopt allocation-backed user roots and page tables
   with validated retirement and generation-checked process slots before
   allowing another CPU to use those roots.
2. Promote the verified single-CPU timer, GICv3 IRQ path, and EL0 exception
   mechanism into reusable HAL components. Generalize context ownership,
   SPI routing and preemptive scheduling without relying on the smoke's
   two statically assigned tasks or one-shot scheduler handoff.
3. Add user address spaces, per-thread context, the full native syscall
   ABI and gated program loading. Run independent EL0 tasks and the existing
   capability IPC, timed wait, isolation and resource-reclaim scenarios on EL0.
4. Build on verified PSCI/SGI bring-up to implement cross-CPU scheduler
   wakeups and TLB invalidation, and test actual context migration. Keep user FP/SIMD
   disabled until ARM ownership, exception and migration handling are verified.
5. Carry VirtIO block, input and display onto a reviewed ARM device/DMA model
   and rerun persistent storage and native device recovery fixtures. Test
   portability to additional firmware or hardware separately. UEFI, arbitrary
   devices and production deployment are outside this bootstrap.

Reference: [QEMU Arm virt platform and boot memory contract](https://www.qemu.org/docs/master/system/arm/virt.html).

## Shared-kernel split and regression gates

Keep a single capability/IPC/process implementation. The maintained library
target-selects its architecture backend; the existing x86 UEFI/BIOS binary
continues to use its x86 entry. Do not enable the existing AArch64 mapper, IRQ
or timer trait stubs by selecting an architecture feature: the tested backend
uses explicit, narrower primitives.

| Existing coupling | Next architecture-neutral boundary | Before moving on |
| --- | --- | --- |
| The x86 entry consumes its bootloader API; AArch64 currently uses a bounded QEMU FDT handoff. | Keep both firmware entries separate over the target-selected kernel library. Next normalize physical-reservation and memory-map inputs for the shared allocator. | Same x86 BIOS/UEFI checks and real ARM QEMU entry; exercise reserved-region exclusion before using the allocator. |
| `transaction.rs`, `sched/mod.rs`, and `ipc/wait.rs` call x86 interrupt masking, per-CPU lookup, stack/context switch and PIT time directly. The queue selection and IPC packets themselves are CPU-independent. | Pass a logical CPU ID and time into common queue, timeout and IPC lifecycle code. At the architecture edge own the interrupt guard, hardware context, timer and new-stack completion callback. Preserve the invariant that no scheduler lock is released before the outgoing context is saved. | Existing queue and timeout tests, x86 preemption and SMP/KVM tests; ARM independent blocked/runnable/retired threads with actual timer preemption. |
| `cap/object.rs`, `process/*` and `syscall/user_mem.rs` directly depend on x86 mapper types and PCI/IRQ teardown. | Share object lifetimes, badges, slot rights and process state. Put frame map/unmap/copy/validate operations behind a process-memory interface with backend-owned root handles. Keep architecture-specific DMA/IRQ teardown behind device capability hooks; unsupported device kinds must fail before publishing authority. | ARM per-process roots, user/kernel permissions, allocator reclamation and blocking copy validation; existing x86 IPC transfers, revocation and remapping still pass. |
| `elf.rs` selects x86 machine type, relocations and CET notes. The stock runtime emits `int 0x80`. | Share bounded segment and stack validation and keep machine type, relocation rules and hardening-note policy architecture-specific. Add an AArch64 runtime SVC adapter for the same `SyscallArgs` semantics, not a Linux ABI. | Two separately loaded ARM EL0 processes exchange a scoped native IPC notification and frame, unprivileged faults are reaped, forged grants are rejected. |

Do this in reviewable commits: first put the x86 implementation behind each
new boundary without changing behavior; then add its AArch64 implementation
with a real guest regression. Do not report a shared-core seam, a host test,
or the static EL0 smoke as satisfying ARM process, SMP or device parity.
