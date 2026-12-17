#!/usr/bin/env bash
# Local verification for the supported x86-64 target. Does not publish, use CI,
# write to a user disk, or activate a desktop environment.
set -euo pipefail
cet=0
tpm=0
signed_tpm=0
while (( $# )); do
  case "$1" in
    --cet) cet=1 ;;
    --tpm) tpm=1 ;;
    --signed-tpm) signed_tpm=1 ;;
    *) echo "Usage: $0 [--cet] [--tpm] [--signed-tpm]" >&2; exit 2 ;;
  esac
  shift
done
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
# The sealed guest fixtures only strip private copies of BIOS payloads.
command -v strip >/dev/null || { echo "GNU strip is required for the sealed BIOS fixtures" >&2; exit 2; }
# Fail before expensive builds when an explicitly requested backend is absent.
if (( tpm || signed_tpm )); then
  required=(swtpm tpm2_changeauth tpm2_create tpm2_createpolicy
    tpm2_createprimary tpm2_evictcontrol tpm2_flushcontext tpm2_getrandom
    tpm2_load tpm2_nvdefine tpm2_nvread tpm2_nvwrite tpm2_pcrextend
    tpm2_pcrread tpm2_policypcr tpm2_startauthsession)
  if (( signed_tpm )); then
    required+=(llvm-strip openssl sbsign sbverify virt-fw-vars sfdisk mkfs.fat mmd mcopy)
  fi
  for dependency in "${required[@]}"; do
    command -v "$dependency" >/dev/null || {
      printf 'Missing optional TPM fixture dependency: %s\n' "$dependency" >&2
      exit 2
    }
  done
fi
# Bootloader's nested cargo install runs outside this checkout. Do not let it
# fall back to a different default toolchain in that directory.
pinned="$(sed -n 's/^channel = "\([^"]*\)"$/\1/p' rust-toolchain.toml)"
test -n "$pinned"
if command -v rustup >/dev/null 2>&1; then
  toolbin="$(dirname "$(rustup which --toolchain "$pinned" cargo)")"
else
  host="$(rustc -vV | sed -n 's/^host: //p')"
  toolbin="${RUSTUP_HOME:-$HOME/.rustup}/toolchains/$pinned-$host/bin"
fi
if [[ -x "$toolbin/cargo" && -x "$toolbin/rustc" ]]; then
  export PATH="$toolbin:$PATH"
fi
qemu_threads="${RUZT_QEMU_TEST_THREADS:-2}"
cache="$(mktemp -d "${TMPDIR:-/tmp}/ruzt-kernel-checks.XXXXXX")"
trap 'rm -rf -- "$cache"' EXIT
export RUZT_QEMU_BUILD_CACHE="$cache"

printf '\n== Host library tests ==\n'
cargo test --locked --lib \
  -p ruzt-abi -p ruzt-cap -p ruzt-elf -p ruzt-enrollment -p ruzt-hal -p ruzt-hal-x86_64 -p ruzt-kernel \
  -p ruzt-virtio -p ruzt-fs -p ruzt-fs-protocol -p ruzt-volume \
  -p ruzt-seal -p ruzt-sealed-checkpoint -p rootsrv

printf '\n== Image tooling tests ==\n'
cargo test --locked -p ruzt-image

printf '\n== Bare-metal x86-64 kernel build ==\n'
(cd kernel/ruzt-kernel && cargo build --locked --bin ruzt-kernel)

printf '\n== Bare-metal userspace and storage libraries without fixture features ==\n'
(cd servers && cargo build --locked --target x86_64-unknown-none \
  -p rootsrv -p consoled -p pcid -p filesrv -p fsprobe \
  -p virtioblkd -p virtiogpud -p virtioinputd -p trustd -p unlockd)
cargo build --locked --target x86_64-unknown-none --lib \
  -p ruzt-seal -p ruzt-sealed-checkpoint -p ruzt-enrollment

printf '\n== Authorized encrypted supervisor and filesrv, without fixture features ==\n'
(cd servers && cargo build --locked --target x86_64-unknown-none -p rootsrv -p filesrv \
  --features rootsrv/authorized-storage,filesrv/brokered-volume)

printf '\n== BIOS, UEFI, userspace and device fixtures (disposable QEMU guests) ==\n'
cargo test --locked -p boot-x86_64 --test boot_test -- --nocapture --test-threads="$qemu_threads"

printf '\n== Ordinary optimized BIOS and UEFI smoke (no guest test features) ==\n'
cargo test --locked -p boot-x86_64 --test release_boot -- --nocapture

printf '\n== Private unlock memory budget and bounded entropy in guests ==\n'
cargo test --locked -p boot-x86_64 --test unlock_memory -- --nocapture
cargo test --locked -p boot-x86_64 --test trust_test -- --nocapture

if (( tpm )); then
  printf '\n== Optional TPM: measured Q35 boots, private unlock and encrypted storage ==\n'
  cargo test --locked -p boot-x86_64 --test trust_test -- --ignored --nocapture --test-threads=1
  cargo test --locked -p boot-x86_64 --test boot_test -- test_real_tpm_ \
    --ignored --nocapture --test-threads=1
  cargo test --locked -p boot-x86_64 --test boot_test -- test_tpm_remount_ \
    --ignored --nocapture --test-threads=1
else
  printf '\nBIOS TPM storage was not tested; use --tpm with swtpm, tpm2-tools and OVMF installed.\n'
fi

if (( signed_tpm )); then
  printf '\n== Optional signed UEFI with measured native encrypted storage ==\n'
  cargo test --locked -p boot-x86_64 --test boot_test -- \
    test_authenticated_uefi_pcr_policy_unseal_mount_and_rollback \
    --ignored --nocapture --test-threads=1
  cargo test --locked -p boot-x86_64 --test boot_test -- \
    test_strict_signed_enrollment_controls_native_storage_mount \
    --ignored --nocapture --test-threads=1
  cargo test --locked -p boot-x86_64 --test boot_test -- \
    test_strict_signed_mount_reenters_after_durable_tpm_ack_loss \
    --ignored --nocapture --test-threads=1
else
  printf '\nSigned UEFI storage was not tested; use --signed-tpm with the documented fixture tools.\n'
fi

if (( cet )); then
  printf '\n== Optional CET: KVM must expose both IBT and user shadow stacks ==\n'
  cargo test --locked -p boot-x86_64 --test boot_test -- test_cet_under_kvm \
    --ignored --nocapture --test-threads=1
else
  printf '\nCET/KVM was not tested; use --cet on a capable KVM host.\n'
fi
