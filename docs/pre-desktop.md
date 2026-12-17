# Storage and Rust drivers before Zephyr

This milestone prepares x86-64 QEMU for persistent native applications. It follows Technical Design Report sections 9, 10, 17, 26 and 28. Each implementation step is committed and pushed after its checks pass. Progress estimates refer to this milestone.

## Accepted direction

- Hardware drivers execute as Rust user-space services using the capability-based driver SDK. Hardware documentation and existing implementations inform Rust buffer ownership, command sequencing and recovery.
- Mesa remains available for later Vulkan and OpenGL integration. The initial display target is VirtIO GPU with software-rendered buffers.
- RuztFS provides named folders, stable object identities, transactions, snapshots and encryption. Native applications operate relative to granted file and folder capabilities. Object identifiers identify data, while capabilities authorize access.
- Application data remains user-controlled. The POSIX compatibility layer translates path-based operations into native services.
- Physical-machine bring-up and Zephyr development follow this milestone.

## Implementation sequence and evidence

The capability metadata foundation is implemented in commit `406cbaa`. All 91 host tests and nine default QEMU fixtures passed. Independent source review found no concrete defects. The two optional CET fixtures were excluded by the default test selection.

The boot-program catalog now issues executable capabilities for named archive entries, with grants derived from the catalog authority. The console resolves its executable through this interface. All 93 host tests and nine default QEMU fixtures passed, including missing names, invalid names and authority, occupied destinations and revocation of issued capabilities.

The driver SDK supports configuration reads through a claimed PCI device's read capability. DMA binding still requires write authority. All 93 host tests and nine default QEMU fixtures passed, including an isolated console reading its delegated EDU function and rejecting unaligned reads and wrong capability types.

`pcid` now performs read-only discovery of directly attached bus-zero functions in its own process. The supervisor queries it for the EDU fixture and automatically retries a read interrupted by service exit after reaping and replacing the instance. The fixture checks read-only authority, reclaimed process memory, a fresh response and rejection of the obsolete endpoint. All 95 host tests and nine default QEMU fixtures passed. The normal launcher also booted all three services and processed Space input with an offscreen display backend. The root Untyped budget is now 32 MiB, with matching bounded allocation support. General driver lifecycle and watchdog work remain.

`virtioblkd` implements modern VirtIO block I/O using checked PCI capabilities, bounded BAR mappings, an 8 KiB DMA arena and remapped MSI-X completions. The safe Rust core validates device features, geometry, ranges, queue ownership and completion identities/lengths. It requires platform DMA translation and durable flush for writable devices. One shared IPC frame carries up to 4 KiB per request. Driver failures discard the old endpoints, reclaim the process/DMA budget and permit one read retry. An interrupted write returns an error without replay. QEMU evidence covers flushed bytes across successive writable guests, read-only media, queue wrap and restart both idle and with a write in flight. This proves the block-service foundation; filesystem transactions and interrupted filesystem commits remain outstanding.

All 103 host tests and ten default QEMU fixtures passed, with two optional CET fixtures excluded by the default selection. The block fixture was rerun after adding supervisor revocation of the previous driver's device and memory descendants. It retains a delegated DMA capability and mapping across driver exit, then verifies their revocation, full budget reclamation and reuse of the mapping address. Transfer rights on the reply endpoint are granted only in that fixture. Normal BIOS and UEFI launcher checks booted the block service, processed Space input and left the raw data image byte-for-byte unchanged. The launcher accepts `--data-disk` for an existing raw image.

Native file and folder services can now authenticate the badge of the endpoint capability used for an IPC request. The receiver gets the invoked sender capability's badge, regardless of the badge on its own receive capability. The kernel ignores a caller-supplied `sender_badge` field. QEMU checks unbadged, badged and moved capabilities, rejection of rebadging, revocation and forged fields in both request and reply. All 103 host tests and ten default QEMU fixtures passed. This prepares the native service authority boundary; filesystem storage is still outstanding.

The `ruzt-fs` operation core now has a volatile memory backend. Sealed, instance-bound handles authorize access; object IDs are metadata. Lookup accepts one validated UTF-8 name within a granted folder, and read-only folder authority remains read-only on lookup. Document edits retain an expected base version, stay invisible until commit and reject concurrent version conflicts. Rename preserves existing handles and pending edits. Removal aborts outstanding edits without recycling object IDs. Configurable quotas include committed and pending buffer capacities; shrink, abort and removal release the corresponding quota. Six new host scenarios cover access scope, cross-instance rejection, atomic publication, conflicts, rename, sparse writes and exhaustion/reclamation. The crate also passes strict Clippy and builds for `x86_64-unknown-none`. The core does not persist its contents.

`filesrv` now runs that core in an isolated process. The native client uses endpoint badges for authority and a private reply endpoint and frame for transport. Kernel frame copies check rights and bounds before touching shared data. Deadline-bound sends withdraw expired packets and grants. Undelivered edit replies release the edit immediately, and active edits have a renewable 30-second inactivity lease. A timeout after a mutation requires checking its result before retrying.

The unprivileged QEMU client receives only a Documents folder, memory and a completion endpoint. It creates, reads, edits and renames a document, exercises concurrent commits and checks read-only grants. The supervisor checks abandoned and expired edits, revoked frames, clean restart, obsolete grants and budget reclamation. Normal BIOS and UEFI launcher checks processed Space and preserved the disposable disk hash. All 112 host tests passed. Ten default QEMU tests passed together and the filesystem fixture passed separately after fixing the destination slot for a lookup expected to fail. The two optional CET tests were excluded.

The [RuztFS v0 development volume](ruztfs-v0.md) adds copy-on-write commits, supervisor-only snapshot retention/release, read-only host inspection, fault-injected recovery, and optional native persistent mounting. This closes the plaintext durability proof, not encrypted user-data acceptance. The normal configuration remains volatile.

1. Bound kernel capability metadata and make allocation fallible. Exercise minting, IPC batch rollback, deletion, revocation and independent-process access at the limit. Run host and QEMU regressions.
2. Extend boot program registration, device discovery and driver supervision for independent service executables. Drivers receive only the PCI, IRQ, DMA and endpoint authorities they require. Validate replacement of a failed driver and rejection of obsolete service handles.
3. Implement Rust VirtIO block I/O and the block service interface, including device geometry, request bounds, completion errors and durable flush. Exercise a disposable data disk across guest reboots. Keep DMA buffers alive through completion and reset.
4. Implement the native filesystem service and RuztFS. Begin with an in-memory service exercising the same native operations, then a versioned disk format and transactional allocation. Add snapshots, bounded reclamation, integrity checks, encryption and key recovery. Provide host-side image creation and read-only inspection tools.
5. Implement keyboard and pointer services plus Rust VirtIO GPU display output. Verify input events, buffer ownership, presentation and service recovery through real QEMU devices.
6. Run the final repository security scan, record remaining findings and verify the acceptance conditions below.

## Durability and isolation requirements

A successful persistent commit must survive a restart when the device honors its advertised persistence guarantees. Root publication follows durable data and metadata writes. Mount validates checkpoint generations and checksums. Allocation, snapshot retention and reclamation belong to the same consistency model.

Crash testing interrupts each persistence stage and checks recovery against acknowledged transactions. Corruption tests require bounded parsing and explicit errors. Encryption tests cover incorrect keys, authenticated data and metadata, nonce uniqueness through recovery, and recovery-key access. Encrypted storage is required for the persistent user-data acceptance milestone.

The supervisor reissues authority to restarted services and clients acquire replacement endpoints. Outstanding I/O and DMA ownership must be resolved before resources can be recycled. Resource exhaustion returns a bounded error to the caller.

## Acceptance

- A native client creates, reads, edits and renames documents through granted folder and file capabilities.
- Committed documents survive guest reboot and interrupted saves without exposing partial committed state.
- Snapshots retain earlier versions and release unreferenced blocks within a bounded reclamation process.
- Encrypted data can be unlocked through the documented key and recovery paths.
- Device and filesystem services can fail and restart while independent clients continue making progress.
- QEMU display output and keyboard/pointer input work through the new services.
- Host tests, applicable QEMU fixtures and the final security review have recorded results.

## References

- [Technical Design Report](../Ruzt_Technical_Design_Report.md)
- [OSTEP crash consistency](https://pages.cs.wisc.edu/~remzi/OSTEP/file-journaling.pdf)
- [Btrfs design](https://btrfs.readthedocs.io/en/latest/dev/dev-btrfs-design.html)
- [RedoxFS](https://github.com/redox-os/redoxfs)
- [Redox PCI discovery and device enablement](https://github.com/redox-os/drivers/blob/master/pcid/src/main.rs)
- [Rust VirtIO drivers](https://github.com/rcore-os/virtio-drivers)
- [VirtIO specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)
- [Rust xHCI register types](https://github.com/rust-osdev/xhci)
