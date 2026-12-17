#!/usr/bin/env bash
# Prepare only disposable test media. No host UEFI variables or keys are read.
set -euo pipefail
umask 077
[[ $# == 5 && -f $1 && -f $2 && $3 = /* && -f $4 && $5 = /* ]] || {
    echo "Usage: $0 KERNEL INITRD ABS_BUILD_DIR OVMF_VARS ABS_NEW_FIXTURE_DIR" >&2
    exit 2
}
kernel=$1 archive=$2 target=$3 vars=$4 fixture=$5
for command in cargo openssl sbsign sbverify virt-fw-vars sfdisk mkfs.fat mmd mcopy; do
    command -v "$command" >/dev/null || { echo "Missing local fixture prerequisite: $command" >&2; exit 2; }
done
mkdir -m0700 -- "$fixture"

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
(cd -- "$repo" &&
    RUZT_AUTH_KERNEL="$kernel" RUZT_AUTH_INITRD="$archive" cargo build --locked \
      -p ruzt-secure-efi --target x86_64-unknown-uefi --target-dir "$target" \
      -Zbuild-std=core -Zbuild-std-features=compiler-builtins-mem)

# Every certificate here belongs only to this scratch fixture. Keys are
# removed as soon as the capsule is signed; the containing directory is
# also owned by the parent temporary fixture and removed on error.
for role in pk kek db; do
    openssl req -new -x509 -newkey rsa:2048 -noenc -sha256 -days 1 \
        -subj "/CN=Ruzt ephemeral storage fixture $role/" -keyout "$fixture/$role.key" \
        -out "$fixture/$role.crt" >/dev/null 2>&1
done
owner=0f9636d9-977f-473c-9d0f-8144a86843bd
virt-fw-vars --input "$vars" --output "$fixture/secure.fd" \
    --delete PK --delete KEK --delete db --delete dbx \
    --set-pk "$owner" "$fixture/pk.crt" --add-kek "$owner" "$fixture/kek.crt" \
    --add-db "$owner" "$fixture/db.crt" --sb >/dev/null
sbsign --key "$fixture/db.key" --cert "$fixture/db.crt" --output "$fixture/signed.efi" \
    "$target/x86_64-unknown-uefi/debug/ruzt-secure-efi.efi"
sbverify --cert "$fixture/db.crt" "$fixture/signed.efi"
rm -- "$fixture/pk.key" "$fixture/kek.key" "$fixture/db.key"

image="$fixture/boot.img"
truncate -s 128M "$image"
sfdisk --no-reread --no-tell-kernel "$image" >/dev/null <<'PARTITIONS'
label: gpt
unit: sectors

start=2048, size=256000, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
PARTITIONS
truncate -s $((128000 * 1024)) "$fixture/esp.fat"
mkfs.fat --invariant "$fixture/esp.fat" >/dev/null
dd if="$fixture/esp.fat" of="$image" bs=1M seek=1 conv=notrunc,sparse status=none
mmd -i "$image@@1048576" ::/EFI ::/EFI/BOOT
mcopy -i "$image@@1048576" "$fixture/signed.efi" ::/EFI/BOOT/BOOTX64.EFI
