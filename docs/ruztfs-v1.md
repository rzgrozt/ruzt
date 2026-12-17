# RuztFS v1 encrypted native volume (experimental)

This is a multi-object filesystem backend, distinct from RuztFS v0 and the
earlier six-sector single-document experiment. In QEMU it serves ordinary
native folder, file and versioned edit operations in the isolated filesrv
process. Both old and new volume modes require their own explicit selection:
an encrypted mount failure never formats the disk or opens a v0 or RAM store.

**Do not put confidential data in the QEMU fixture.** It embeds a fresh,
disposable recovery credential in one test-only guest executable, and its
simulation stores the root commitment on the same throwaway disk. That is an
integration test, not TPM, secure boot, operator authentication or rollback
protection. There is no production encrypted-volume switch until the
independent credential, freshness, memory and power-loss gates are met.

## Data, identity, and publication

- All records are 4096 bytes. Two encrypted checkpoint blocks alternate.
  Each checkpoint authenticates geometry, exact sequence, the live tree and
  a bounded set of retained snapshot tree descriptors. A descriptor's
  physical slot, generation and manifest length are checked before I/O.
- Each copy-on-write tree occupies one bounded fixed-size extent comprising
  up to 16 sealed manifest pages and 256 padded file-record positions. The
  encrypted manifest includes the native parent/object/version/name tree and
  the exact detached tag for every file block. The checkpoint carries each
  exact manifest page tag. All coordinates come from parent-verified
  information; malformed, swapped, missing, trailing or unauthenticated
  records cannot silently substitute a different file or tree.
- A dedicated, keyed BLAKE2b-512 domain derives a separate AES-SIV file key
  from the volume master, volume ID and nonzero file ID. IDs are never reused
  within a volume even after deletion or snapshot release. Unlike the
  single-document experiment, this version has no per-file wrapping table;
  compromise of the master exposes all its retained trees. There is no
  encrypted secure-erasure, revocation or global rekey mechanism.
- A writer must uniquely own the disk and its **independent** anchor for its
  whole session. It stages data and manifest in an unreferenced extent,
  flushes, writes the alternate checkpoint and flushes again. Only then may
  it call the anchor's compare-and-publish. A client receives success only
  after authoritative publication succeeds. A write or publish with unknown
  outcome poisons the mount. Reopen using the actual anchor before another
  request; *never* blindly replay the edit.
- The anchor interface reads or replaces a 48-byte exact commitment:
  `RZV1ANC\0`, volume ID (16), sequence (8, little-endian), checkpoint tag
  (16). Parsing is not provenance. A new candidate with the same retry
  sequence and coordinates has different authentication tags. The anchored
  version, not the apparent newest bank, is selected on mount. No fallback
  to a previous root on damage. The active checkpoint, plus its bounded
  pinned snapshot roots, determine which tree extents may be reused.
- Authenticated names, length and file contents are not visible as
  plaintext on disk. The whole-volume size, data placement patterns,
  checkpoint frequency, equality at identical AES-SIV contexts, and old
  ciphertext can still leak. No forensic secure-erasure claim is made.
- Writable guest mounts require flush-capable VirtIO storage. Host-side
  verification in the QEMU harness opens the image read-only. There is no
  production guest unlock or installer in the fixture.

## Running the isolated checks

```sh
cargo test --locked -p ruzt-seal -p ruzt-volume
cargo test --locked -p boot-x86_64 --test boot_test test_sealed_native_hierarchy_reopens_across_guests_without_accepting_unpublished_tree -- --exact
```

Host tests inject dropped and torn writes at each write/flush step, both
possible outcomes of a failed anchor update, damages to checkpoint,
manifest and payload, master mismatch, stale-generation selection, and
snapshot/identity recovery. The QEMU fixture writes a hierarchy containing
two files, one 4100 bytes long, pins a prior generation and jumps at the
boundary between the candidate checkpoint's flush and external publication.
It terminates the disposable QEMU process without graceful guest shutdown;
a fresh guest and read-only host verifier reopen the committed versions.
An authenticated envelope with a modified byte must refuse mount and keep
all media unchanged, while keyboard input still works. These checks are
not physical power failure, real TPM provisioning, or evidence of complete
trusted boot.


## Measured TPM authority path

The opt-in `brokered-volume` filesrv variant does not open the simulation's
on-image anchor. It receives a dedicated session to `trustd` and a separate
one-shot master-key custody frame from an authorized launcher. It copies the
opaque key, wipes the frame and disposes of the grant. It cannot access the
TPM locality, the operator passphrase, TPM secret, recovery key or ordinary
disk-based anchor. Ready is separate from native file RPC and only follows
full authentication of the broker-selected live tree. The broker receives
the platform locality separately, checks a PCR-authorized, write-all NV
index scoped to the volume, and owns one request/reply channel for that
writer. Filesrv does not release a successful edit reply until it receives
and rechecks the exact externally committed anchor. After an ambiguous reply
it exits with the session poisoned; the bootstrap will not reuse those channels.

An optional Linux QEMU fixture uses an isolated swtpm instance and tpm2-tools.
It records actual BIOS SHA-256 PCR9 for the fixture initrd, reproduces that
measurement while provisioning a separate TPM NV index, and boots from that
same image. NV lives outside the data image. The fixture checks a two-file
transaction sequence and snapshot, an abrupt stop between durable checkpoint
and NV publication, an ordinary reboot, and refusal of an old complete disk
after the TPM retained the later commitment. Neither a fixture recovery key
nor its PCR9-only policy is a production credential. Measurements alone do not
prove who authenticated the loader. Production requires a trusted measured
boot chain and operator unlock, not an embedded master in the boot archive.
The test does not emulate physical loss of TPM power during an NV write.

```sh
cargo test --locked -p boot-x86_64 --test boot_test tpm_volume::test_real_tpm_anchor_rejects_a_complete_stale_encrypted_disk -- --ignored --exact
cargo test --locked -p boot-x86_64 --test boot_test test_sealed_native_normal_unlock_uses_private_budget_without_recovery_fallback -- --exact
```

The second swtpm test removes the embedded-master shortcut. Its PCR-policy
simulation stores the normal factor as a persistent TPM object, and the guest
`unlockd` obtains it with real PCR-authorized TPM2_Unseal. The full Argon2id
profile uses 64 MiB of private pages. Only the resulting master goes in the
one-shot frame; the worker exits before trustd acquires the locality. For the
disposable test only, the image embeds a known test passphrase and its public
wrapped keyring. This is not a configured operator authentication path.
The measured BIOS fixture still does not assert secure boot by a signed EFI
loader, and is not included in the default storage launch configuration.

```sh
cargo test --locked -p boot-x86_64 --test boot_test tpm_volume::test_real_tpm_unseal_opens_native_files_and_refuses_disk_rollback -- --ignored --exact
```

The combined fixture additionally needs the host `strip` command to remove
debug symbols from private copies of its BIOS boot payload. All loaded
instructions and data remain in the archive measured by the guest. The
trusted PCR policy is then enrolled against that exact archive.

### Controlled live recovery after an uncertain acknowledgement

The measured TPM test also exercises explicit same-boot reauthentication after
filesrv exits between a **successful TPM publish/readback** and its application
reply. This is the complementary failure to the earlier pre-publication cut:
the client did not get an acknowledgement, but the new version is durable.

The supervisor waits for the first filesystem process to be reaped, revokes
its issued object/edit rights, then resets the block endpoints only after
the previous driver's device/DMA lifetime has ended. It retires and reaps the
old anchor broker and revokes its TPM locality descendants before starting a
fresh unlock worker on the same measured boot. The old one-shot master had
already been wiped from its custody frame, and the previous filesrv instance
is dead. The fixture asserts two independent unlock processes and a single
kernel boot. It uses its known test passphrase again: no key-caching or
transparent operator-free reopen exists in the ordinary configuration.
Outside the fixture, a new explicitly authorized unlock (normally reentering
the passphrase, or deliberately using the recovery credential) would be
required before issuing new filesystem authority. If reauthentication, reaping
or publication state cannot be verified, storage stays unavailable. It never
switches to plaintext, and it never blindly repeats a prior edit.

On fresh grants the fixture checks that the old capability is invalid and
reads back exact version 3 and all 4100 bytes under the live TPM commitment.
Only then does it issue a different edit at that known version. The host
reads back the exact TPM sequence and resulting version 4, with the original
file identity and retained snapshot intact.

```sh
cargo test --locked -p boot-x86_64 --test boot_test tpm_volume::remount::test_tpm_remount_reauthenticates_and_reads_back_ambiguous_success -- --ignored --exact
```

A strict launcher must also reauthorize the public enrollment descriptor
before giving a fresh read-only descriptor frame to each replacement worker.
A deployment can pin its provisioning authority's public key in the verified
boot capsule, then verify a detached enrollment signature over the actual
volume, keyring, seed handle, NV index and enrolled TPM policy. The
descriptor must arrive independently of the operator credential and the
archive measured by its own policy. Neither firmware measurements nor TPM
access alone authenticate a new descriptor. The BIOS live-remount fixture
uses explicitly test-provisioned PCR9 with disposable credentials; it does
not implement a signed enrollment delivery or operator login flow.

## Strict supervisor authority boundary

The optional authorized-storage launcher accepts an opaque verified
enrollment from the Ed25519 verifier, not a caller-selected wrapped header
or a raw descriptor from the disk. Its operator input interface allocates a
new frame, permits a WRITE-only grant to an authorized provider, revokes all
its descendants before passing it to unlockd, and wipes the dedicated frame
on release. The normal launcher does not read or cache that payload.
Default-feature unlockd receives the independently verified descriptor via
a separately attenuated READ-only grant, and receives the TPM locality only
for an explicit normal unlock. Recovery still requires a selected enrollment
that specifically permits recovery; the subsequent trustd mount still
requires the enrolled live TPM anchor.

After an authenticated unlock reply and confirmed process reap, the
supervisor starts default-feature trustd with fresh channels and that
read-only verified descriptor. A successful startup on an empty NV index is
not mount authority. The supervisor explicitly reads the nonempty enrolled
volume's live commitment and binds that exact value into the filesrv startup
handoff. Filesrv independently compares its first broker result before
mounting. The ordinary boot does not activate this path.

The same-boot reentry helper keeps only authenticated public admission
evidence (enrollment identity, realm, epoch and a last-observed root floor)
after revoking old filesystem/broker endpoints and observing process/DMA
cleanup. It will not change the enrollment, accept an older sequence, or
accept different bytes at the last observed sequence. Reentry needs both a
fresh verification and a new explicit credential. This is not a promise that
the runtime can classify an ambiguous commit from a transport error alone,
and no mutation is replayed.

The signed strict QEMU fixture obtains its detached **public** envelope from
the reserved final data-image block, independently verifies it with a
provisioning public key pinned in the EFI payload, and synthesizes only the
disposable test operator input. That fixture transport is not an ordinary
login, kernel disk selector, or production provisioning CLI.

The optional strict signed OVMF reentry fixture joins these acceptance gates
in **one** verified boot. The guest receives a detached public enrollment
from the data-image suffix, verifies its signature against the pinned
provisioning key, and uses ordinary strict trustd/unlockd with PCR4/7/9.
It loses the application ACK after a real TPM commit, retires filesrv and
its block/broker sessions, and explicitly requires both a new signature
verification and a fresh input frame. The second strict mount pins TPM
sequence 8, rejects retained capabilities to the old root and old file,
and verifies committed version 3 without replay before issuing an
independent version 4 edit. A host witness checks final sequence 9 and exact
file bytes while retaining the snapshot. A keyboard event still reaches the
same guest; no plaintext path is selected. The disposable credential source
is not a production operator path.

```sh
cargo test --locked -p boot-x86_64 --test boot_test tpm_volume::strict_reentry::test_strict_signed_mount_reenters_after_durable_tpm_ack_loss -- --ignored --exact
```
