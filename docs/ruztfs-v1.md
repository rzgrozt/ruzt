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
