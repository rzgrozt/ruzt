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
