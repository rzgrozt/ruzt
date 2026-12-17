# Native development volumes

RuztFS v0 is a bounded, **unencrypted** format for disposable, non-sensitive data.
The ordinary service configuration stays in memory. To opt in to durable
storage, build *both* services in development-volume mode with the pinned
toolchain. Use a new image filename; do not pass a real disk or use a test
feature in the normal launcher.

```sh
# From the workspace root; first build the kernel and the standard boot services
# as in README.md. The caller chooses a new, non-existing image path.
cargo run --locked -p ruzt-image -- create-v0 ./scratch-v0.img 16
(cd servers && cargo build --locked --target x86_64-unknown-none \
    -p rootsrv -p filesrv --features rootsrv/dev-volume,filesrv/dev-volume)
cargo run --locked -p boot-x86_64 -- --data-disk ./scratch-v0.img
# After closing QEMU:
cargo run --locked -p ruzt-image -- inspect ./scratch-v0.img
```

A non-existing disk file cannot be attached; the formatter exclusively creates
a new file and never overwrites an existing path. The guest does not format a
disk. An opt-in mount requires suitable writable media with durable flush and
a valid v0 checkpoint; failure does not silently start an empty filesystem.
Rebuild the two services without the feature to return to a volatile boot.

## On disk and recovery

The first two 4096-byte blocks are alternating checksummed checkpoints. Each
names its live generation and up to eight retained generations, subject to
space. Data and catalog records use bounded whole-tree extents. A commit
writes a free extent, flushes, writes a new checkpoint, then flushes again
before acknowledging the change. The format hashes ordered padded blocks and
checks object structure before exposing any files. Mount may select the prior
valid generation if the newest live tree is damaged. If neither can be
validated, it returns an error. SHA-256 **is not authentication** against a
writer who can recompute the hashes.

The supervisor's unbadged endpoint can retain the live generation, enumerate
retained generations in order and release one. Ordinary file, edit and folder
capabilities (including the root folder) cannot use these operations. Volatile
sessions return Unavailable. Retain is idempotent and returns the generation
in the first eight little-endian frame bytes; Next takes a generation cursor
(zero starts enumeration) and returns the next generation in the same format
or End. Release takes a nonzero generation; a repeated release returns NotFound.
These are administrator operations, not a new unprivileged document API.
The guest has no snapshot browser or “restore in place” operation. Read-only
host inspection can list and validate retained snapshots. The two most recent checkpoint references and retained
snapshots pin extents. A superseded checkpoint is durably replaced before its
last-reference extents may be reused. File identities and committed versions
survive remount; capability grants, open edits and leases do not. This is not a
Linux filesystem, a general-purpose disk layout or a large-volume backend.
It has no password, encryption/recovery key, hardware power-loss certification
or complete DE-facing session manager.

## Live service failures

For a mounted development volume, the normal supervisor watches the filesrv
process status alongside its input sources. On the first unexpected exit it
invalidates client grants, retires both directions of the old block RPC channel
and waits for the old driver to be reaped before reclaiming device/DMA and
memory authority. A replacement driver gets fresh request/reply channels;
filesrv mounts the last valid checkpoint and obtains a new root capability.
The supervisor **does not reissue an interrupted mutation**. A client must
reacquire authority and inspect the committed object/version before deciding
whether to make a new edit. There is no automatic transparent migration of
open application handles, leases or edits.

The device operation limit is five seconds. The block RPC allows seven seconds
for request/completion delivery and the driver sends replies with a deadline.
The filesystem client has a separate two-second call budget: a slow commit can
outlive its caller. A client timeout alone does not prove a failed commit.
Failed handshakes, a driver which does not confirm exit before its deadline,
or a second filesrv exit disable automatic recovery for the rest of that boot.
A failed drain is not permission to recycle hardware resources. Input/console
can continue once bounded recovery returns. Guest mounts still require
**writable media advertising flush**; read-only inspection is a separate host
tool, not a read-only guest mount. Nothing here enables encrypted user storage.

## Regression evidence

```sh
cargo test --locked -p ruzt-fs -p ruzt-fs-protocol -p ruzt-volume -p ruzt-image
cargo test --locked -p boot-x86_64 --test boot_test test_native_volume_mount_without_test_rpc_leaves_image_unchanged -- --exact
cargo test --locked -p boot-x86_64 --test boot_test test_ruztfs_reopens_committed_document_across_guests -- --exact
cargo test --locked -p boot-x86_64 --test boot_test test_native_volume_reaps_failed_peers_and_remounts_without_replay -- --exact
```

The first QEMU fixture checks that a mounted, unmodified image remains identical
byte for byte without either volume fault-injection feature. It then damages
both checkpoint signatures and verifies the next ordinary mount refuses the
image without changing a byte or switching to RAM. The other commits
a 4100-byte document, stops the filesystem service between the replacement's
data flush and checkpoint publication, confirms the caller receives no success,
and kills that disposable QEMU process rather than shutting the guest down.
The supervisor pins the initial, empty document generation before the
acknowledged save. Ordinary document and root-folder grants are denied
administrative access; host inspection confirms that the pinned tree still
contains the empty version while the live tree contains the saved bytes.
The supervisor enumerates and releases that snapshot after reboot.
A fresh guest and the separate read-only host mount verify the old identity,
version and all bytes. Abruptly stopping QEMU is not the same as cutting power
to the host drive. The host fault model separately injects dropped and torn
writes and failed persistence barriers, including checkpoint reclamation.


The live-remount fixture leaves an actual block read accepted with no receiver
for its old reply. Without rebooting, the supervisor verifies the old file
grant is unusable, reopens and checks all 4100 bytes of acknowledged version
2, and only then saves a separate version 3. The replacement exits deliberately:
there is exactly one restart, the guest still processes Space, and a read-only
host mount sees the independently verified version 3, not the abandoned edit.
