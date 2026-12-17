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
