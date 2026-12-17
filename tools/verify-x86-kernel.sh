#!/usr/bin/env bash
# Local verification for the supported x86-64 target. Does not publish, use CI,
# write to a user disk, or activate a desktop environment.
set -euo pipefail
case "${1:-}" in
  "") cet=0 ;;
  --cet) cet=1 ;;
  *) echo "Usage: $0 [--cet]" >&2; exit 2 ;;
esac
if (( $# > 1 )); then
  echo "Usage: $0 [--cet]" >&2
  exit 2
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
qemu_threads="${RUZT_QEMU_TEST_THREADS:-2}"
cache="$(mktemp -d "${TMPDIR:-/tmp}/ruzt-kernel-checks.XXXXXX")"
trap 'rm -rf -- "$cache"' EXIT
export RUZT_QEMU_BUILD_CACHE="$cache"

printf '\n== Host library tests ==\n'
cargo test --locked --lib \
  -p ruzt-abi -p ruzt-cap -p ruzt-hal -p ruzt-hal-x86_64 -p ruzt-kernel \
  -p ruzt-virtio -p ruzt-fs -p ruzt-fs-protocol -p ruzt-volume \
  -p ruzt-seal -p ruzt-sealed-checkpoint

printf '\n== Image tooling tests ==\n'
cargo test --locked -p ruzt-image

printf '\n== Bare-metal x86-64 kernel build ==\n'
(cd kernel/ruzt-kernel && cargo build --locked --bin ruzt-kernel)

printf '\n== Bare-metal userspace and storage libraries without fixture features ==\n'
(cd servers && cargo build --locked --target x86_64-unknown-none \
  -p rootsrv -p consoled -p pcid -p filesrv -p fsprobe \
  -p virtioblkd -p virtiogpud -p virtioinputd)
cargo build --locked --target x86_64-unknown-none --lib \
  -p ruzt-seal -p ruzt-sealed-checkpoint

printf '\n== BIOS, UEFI, userspace and device fixtures (disposable QEMU guests) ==\n'
cargo test --locked -p boot-x86_64 --test boot_test -- --nocapture --test-threads="$qemu_threads"

printf '\n== Ordinary optimized BIOS and UEFI smoke (no guest test features) ==\n'
cargo test --locked -p boot-x86_64 --test release_boot -- --nocapture

if (( cet )); then
  printf '\n== Optional CET: KVM must expose both IBT and user shadow stacks ==\n'
  cargo test --locked -p boot-x86_64 --test boot_test -- test_cet_under_kvm \
    --ignored --nocapture --test-threads=1
else
  printf '\nCET/KVM was not tested; use --cet on a capable KVM host.\n'
fi
