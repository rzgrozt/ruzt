# Private memory for volume unlock

The native Argon2id profile needs an exact 64 MiB scratch slice. It does not fit
the normal 16 MiB userspace heap or the ordinary 32 MiB supervisor RAM grant.
The x86-64 kernel's opt-in `unlock-memory` feature reserves a distinct
128 MiB naturally aligned Untyped region for the initial trusted supervisor.
The ordinary grant is unchanged. No service automatically inherits the large
region, and failure to reserve it is reported without changing normal boot
into an insecure unlock mode.

The supervisor can use `ROOTSRV_UNLOCK_UNTYPED` as the launch budget for a
private unlock worker without transferring the Untyped capability. The worker
may map anonymous scratch in its own address space in bounded batches, with no
file, DMA or shared-memory grant for those pages. The unlock protocol must
wipe scratch and keys before releasing them; kernel reclaim also scrubs owned
pages before returning them to the budget. Keep the worker's heap separate.
A fixed-size 64 MiB KDF workspace does not imply a 64 MiB ordinary heap.

A disposable QEMU guest with 512 MiB tests capability attenuation, failed
large allocation with the original grant, successful private mappings, and
complete reaping through two successive worker launches:

```sh
cargo test --locked -p boot-x86_64 --test unlock_memory -- --nocapture
```

This supplies memory for a future encrypted guest unlock. It does not
provision a credential, choose an entropy source, use a TPM, or mount a disk.
