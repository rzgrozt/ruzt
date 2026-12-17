#!/usr/bin/env bash
# Local single-CPU AArch64 QEMU virt acceptance, not a full userspace port.
set -euo pipefail
if (( $# )); then
  echo "Usage: $0 (set QEMU_SYSTEM_AARCH64 to override the emulator)" >&2
  exit 2
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
target=aarch64-unknown-none-softfloat
qemu="${QEMU_SYSTEM_AARCH64:-qemu-system-aarch64}"
if ! command -v -- "$qemu" >/dev/null; then
  echo "No AArch64 system emulator found: $qemu" >&2
  exit 1
fi
command -v timeout >/dev/null || { echo "GNU timeout is required" >&2; exit 1; }
export QEMU_SYSTEM_AARCH64="$qemu"

printf '\n== AArch64 FDT, image and architecture host tests ==\n'
cargo test --locked -p ruzt-kernel --lib aarch64::
cargo test --locked -p ruzt-kernel --lib boot_memory::
cargo test --locked -p ruzt-elf -p ruzt-hal-aarch64 --lib

printf '\n== Strict lint of maintained AArch64 kernel and boot programs ==\n'
cargo clippy --locked -p ruzt-kernel --lib --no-default-features \
  --features arch-aarch64 --target "$target" --no-deps -- -D warnings
cargo clippy --locked -p boot-aarch64 -p aarch64-probe --target "$target" \
  --no-deps -- -D warnings

printf '\n== Real QEMU virt boot and isolated EL0 execution ==\n'
cargo test --locked -p boot-aarch64 --test qemu_boot -- --ignored --nocapture
