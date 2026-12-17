# Authenticated UEFI capsule (x86-64)

The ordinary BIOS path and ordinary upstream UEFI loader are development paths,
not authenticated boot. The pinned upstream EFI loader opens the kernel ELF,
boot configuration and initial archive as separate files. Signing only that
loader cannot authenticate those inputs.

The separate `ruzt-secure-efi` binary builds one EFI application from an
explicit kernel ELF and deterministic boot archive. These bytes are inside the
signed PE image, not adjacent files. The supported trust transition is:

1. The platform's UEFI Secure Boot implementation verifies the EFI image
   against the locally enrolled trust policy before running it.
2. The capsule requires `SecureBoot=1` and `SetupMode=0` from the global
   EFI variables. It refuses to boot when either property cannot be verified.
3. It copies only the admitted embedded payloads into page-aligned memory,
   obtains firmware ACPI and memory metadata, exits boot services and hands
   off to the pinned bootloader library and Ruzt kernel BootInfo ABI. No
   alternate kernel, archive, JSON, shell action or network fetch is accepted
   by the capsule.

This policy trusts firmware and the signing authority. It does not stop an
enrolled issuer from signing different or older software, secure BootOrder,
prove an absence of revoked firmware, or replace measured boot. A production
TPM policy should separately bind an approved measured boot identity (for
example firmware measurements including the EFI image on platforms where
PCR4 does so) and firmware trust policy, plus the measured Ruzt archive;
PCR9 from a kernel by itself is not a chain of trust. Production signing,
key enrollment and revocation, anti-rollback policy, physical firmware and
ordinary unencrypted boot are not upgraded by this test path.

## Disposable OVMF acceptance

Use the project's pinned Rust nightly with `rust-src` and run:

```sh
tools/verify-uefi-authentication.sh
```

The local prerequisites are QEMU, a matching 4 MiB Secure Boot-capable OVMF
code and blank variables template, `openssl`, `sbsign`, `sbverify`,
`virt-fw-vars`, `sfdisk`, `mkfs.fat`, mtools, Python and GNU tar. Override
the firmware file paths with `OVMF_CODE` and `OVMF_VARS` when needed.
`RUZT_AUTH_BUILD_CACHE` can point to a dedicated absolute target directory.

The verifier creates temporary keys and isolated variable stores and regular
disk image files. It never accesses host EFI variables or an existing key.
A signed capsule must start the normal kernel and native filesystem even
when detached ESP payload names contain invalid data. Unsigned and altered
images must be rejected by enrolled firmware, and an otherwise valid capsule
must refuse to start Ruzt when Secure Boot is not enrolled. No test keys or
signed images belong in the repository.

### Same-guest measured boot

With `swtpm` installed, the optional combined check is:

```sh
tools/verify-uefi-authentication.sh --measured
```

It signs the alternate test kernel built with `qemu-tpm-read-boot-pcrs`. In a single
Secure Boot-enabled guest, the authenticated capsule must enter Ruzt, extend
and read the SHA-256 measurement of its embedded initrd in a real emulated
TPM's PCR9, and reach the native filesystem. The harness compares the kernel-reported
archive digest with the exact host-side signed input, and requires nonzero
readbacks of firmware PCR4/PCR7 and the kernel-extended PCR9. It does not
provision those observed values as a release policy. The only TPM device is a private
`swtpm` backend; no host TPM access or unsealing is performed. This joins the
authentication and measurement checks without granting storage custody or
proving TPM policy-based key release.

### Signed, measured encrypted storage

The opt-in signed storage test uses the same isolated OVMF/swtpm trust
boundary and the native VirtIO block and filesystem services:

```sh
cargo test --locked -p boot-x86_64 --test boot_test \
  test_authenticated_uefi_pcr_policy_unseal_mount_and_rollback -- --ignored
```

It requires the same OVMF and signing tools, plus `swtpm`, `tpm2-tools`
using the swtpm TCTI, `llvm-strip`, and `sha256sum`. It creates its own
signed boot image, encrypted data disk and TPM state. Only private fixture
copies of the binaries are stripped; no build artifact is rewritten behind
another caller. Each cold boot gets an identical copy of the enrolled
variables template.

The fixture first boots that signed image without provisioned storage keys.
It collects successful SHA-256 PCR_Extend inputs from that disposable swtpm's
command transcript. It then replays the actual ordered inputs into the
boot-cleared simulator, requiring exact equality with the guest's observed
PCR4/7/9 and with the measured archive's host-side digest. That replay is
a test provisioning aid, not production remote attestation. The root NV
index accepts policy read/write only, and the persisted platform secret is
sealed to the same PCR4/7/9 policy. Firmware-authorized, identically measured
boots must unlock the native encrypted volume, commit and reopen documents
after an interrupted publication, then refuse a replay of the entire stale
data disk without changing it. The BIOS test remains separate and uses
PCR9 only.

The provisioning credentials, TPM object/index and certificates are temporary
test values; this is not real-firmware enrollment or the production storage
provisioning path.

### Default brokers with detached enrollment

This separate signed-guest test leaves `trustd` and `unlockd` on their default
strict configuration, with neither `fixture-provision` nor `fixture-pcr9`:

```sh
cargo test --locked -p boot-x86_64 --test boot_test \
  test_strict_signed_enrollment_controls_native_storage_mount -- --ignored
```

The fixture generates an Ed25519 authority separate from the ephemeral
firmware signing keys. Its public key, test realm, expected volume and fixed
epoch are pinned before the first measured boot. It cannot sign the detached
record until the real firmware/guest measurements have been replayed and
the TPM has enrolled the policy and initial external commitment. The
resulting 193-byte public record binds that policy, seed handle, anchor
index and wrapped header to the approved scope. It is not part of the
measured boot image.

The launcher reads exactly one public block outside the sealed tree. The
remainder of that block must be zero. The data disk itself is still
writable for the filesystem; the bounded enrollment read is read-only.
With the same EFI image, TPM state and data disk, an empty block and a
corrupted signature must both be refused before the launcher creates any
credential or broker process. Neither refusal may change the disk or
external commitment. Then the valid record must authorize both default
brokers and an encrypted mount supplied with a freshly written fixture
credential frame. The test exercises publication before a simulated power
cut, reopening committed data and refusing a stale complete disk with the
valid public record still present.

The public descriptor is not a credential. The test shim supplies only a
known disposable passphrase. This does not configure a production operator
input route, a signing service, a physical TPM or a host firmware key.
