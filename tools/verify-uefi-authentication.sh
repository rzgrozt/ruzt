#!/usr/bin/env bash
# Opt-in VM acceptance. Never accesses the host EFI variable filesystem.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$repo"

measured=false
if [[ $# == 1 && $1 == --measured ]]; then
    measured=true
elif [[ $# != 0 ]]; then
    printf 'Usage: %s [--measured]\n' "$0" >&2
    exit 2
fi
extra=()
kernel_features=()
if "$measured"; then
    extra=(swtpm)
    kernel_features=(--features qemu-tpm-read-boot-pcrs)
fi

for cmd in cargo openssl sbsign sbverify virt-fw-vars qemu-system-x86_64 sfdisk mkfs.fat mmd mcopy python3 tar "${extra[@]}"; do
    command -v "$cmd" >/dev/null || { printf 'Missing local prerequisite: %s\n' "$cmd" >&2; exit 2; }
done
code=${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd}
vars=${OVMF_VARS:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}
test -f "$code" && test -f "$vars" || { echo 'Set OVMF_CODE and OVMF_VARS to matching Secure Boot-capable OVMF files.' >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/ruzt-secure-efi.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
target=${RUZT_AUTH_BUILD_CACHE:-"$work/target"}
[[ "$target" = /* ]] || { echo 'RUZT_AUTH_BUILD_CACHE must be absolute.' >&2; exit 2; }
programs=(rootsrv consoled pcid virtioblkd filesrv virtiogpud virtioinputd)
names=()
for name in "${programs[@]}"; do names+=(-p "$name"); done
(cd servers && cargo build --locked --target x86_64-unknown-none --target-dir "$target" "${names[@]}")
(cd kernel/ruzt-kernel && cargo build --locked --target-dir "$target" "${kernel_features[@]}")
guest="$target/x86_64-unknown-none/debug"
tar --format=ustar --mtime=@0 --owner=0 --group=0 -cf "$work/initrd" -C "$guest" -- "${programs[@]}"
if "$measured" && [[ $(stat -c %s "$work/initrd") -gt 67108864 ]]; then
    echo 'Measured archive exceeds the kernel fixture limit of 64 MiB.' >&2
    exit 1
fi
RUZT_AUTH_KERNEL="$guest/ruzt-kernel" RUZT_AUTH_INITRD="$work/initrd" \
    cargo build --locked -p ruzt-secure-efi --target x86_64-unknown-uefi --target-dir "$target" \
      -Zbuild-std=core -Zbuild-std-features=compiler-builtins-mem
unsigned="$target/x86_64-unknown-uefi/debug/ruzt-secure-efi.efi"

# Fixture identities are generated under a private temporary directory, not
# passed in from the user's hardware or existing signing configuration.
for role in pk kek db; do
    openssl req -new -x509 -newkey rsa:2048 -noenc -sha256 -days 1 \
        -subj "/CN=Ruzt ephemeral test $role/" -keyout "$work/$role.key" -out "$work/$role.crt" >/dev/null 2>&1
done
owner=0f9636d9-977f-473c-9d0f-8144a86843bd
virt-fw-vars --input "$vars" --output "$work/secure.fd" \
    --delete PK --delete KEK --delete db --delete dbx \
    --set-pk "$owner" "$work/pk.crt" --add-kek "$owner" "$work/kek.crt" \
    --add-db "$owner" "$work/db.crt" --sb >/dev/null
virt-fw-vars --input "$vars" --output "$work/unenrolled.fd" \
    --delete PK --delete KEK --delete db --delete dbx --set-false SecureBootEnable >/dev/null
sbsign --key "$work/db.key" --cert "$work/db.crt" --output "$work/signed.efi" "$unsigned"
sbverify --cert "$work/db.crt" "$work/signed.efi"
if ! "$measured"; then
# Both protected byte ranges are tested independently without running
# corrupted code. The archive mutation is in tar padding.
python3 - "$work" "$guest/ruzt-kernel" <<'PY'
from pathlib import Path
import sys

directory, kernel = map(Path, sys.argv[1:])
signed = (directory / "signed.efi").read_bytes()
for label, input_file in [("archive", directory / "initrd"), ("kernel", kernel)]:
    data = bytearray(signed)
    payload = input_file.read_bytes()
    offset = data.find(payload)
    if offset < 0 or data.find(payload, offset + 1) >= 0 or (label == "archive" and payload[-1] != 0):
        raise SystemExit(f"could not locate unique embedded {label} bytes")
    data[offset + len(payload) - 1] ^= 1
    (directory / f"altered-{label}.efi").write_bytes(data)
PY
for payload in archive kernel; do
    if sbverify --cert "$work/db.crt" "$work/altered-$payload.efi" >/dev/null 2>&1; then
        printf 'Altered %s unexpectedly verifies\n' "$payload" >&2
        exit 1
    fi
done

fi

make_esp() {
    local image=$1 efi=$2
    truncate -s 128M "$image"
    # All writes target this regular file, without a loop device or mount.
    sfdisk --no-reread --no-tell-kernel "$image" >/dev/null <<'PARTITIONS'
label: gpt
unit: sectors

start=2048, size=256000, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
PARTITIONS
    truncate -s $((128000 * 1024)) "$work/esp.fat"
    mkfs.fat --invariant "$work/esp.fat" >/dev/null
    dd if="$work/esp.fat" of="$image" bs=1M seek=1 conv=notrunc,sparse status=none
    mmd -i "$image@@1048576" ::/EFI ::/EFI/BOOT
    mcopy -i "$image@@1048576" "$efi" ::/EFI/BOOT/BOOTX64.EFI
    # Deliberately distribute unusable detached payloads. Verified boot
    # must use the authenticated bytes, never these names.
    printf 'not a kernel, archive, or boot configuration\n' > "$work/untrusted"
    for name in kernel-x86_64 ramdisk boot.json; do
        mcopy -i "$image@@1048576" "$work/untrusted" "::/$name"
    done
}

make_esp "$work/signed.img" "$work/signed.efi"
if ! "$measured"; then
    make_esp "$work/unsigned.img" "$unsigned"
    make_esp "$work/altered-archive.img" "$work/altered-archive.efi"
    make_esp "$work/altered-kernel.img" "$work/altered-kernel.efi"
fi
python3 - "$work" "$code" "$measured" <<'PY'
from pathlib import Path
import hashlib
import re
import shutil
import subprocess
import sys
import time

directory, firmware = map(Path, sys.argv[1:3])
measured = sys.argv[3] == "true"
firmware_refusal = (b"Security Violation", b"Access Denied -- rejected probably by Secure Boot")
filesystem_ready = (b"rootsrv: supervised volatile native filesystem ready",)
admitted = (b"Ruzt: admitted authenticated EFI capsule",)
cases = [
    ("accepted", "signed.img", directory / "secure.fd", [admitted, filesystem_ready]),
    ("unsigned", "unsigned.img", directory / "secure.fd", [firmware_refusal]),
    ("altered-archive", "altered-archive.img", directory / "secure.fd", [firmware_refusal]),
    ("altered-kernel", "altered-kernel.img", directory / "secure.fd", [firmware_refusal]),
    ("unenrolled", "signed.img", directory / "unenrolled.fd", [(b"Ruzt: Secure Boot required",)]),
]
if measured:
    cases = [(
        "authenticated-measurement", "signed.img", directory / "secure.fd",
        [admitted, (b"TPM fixture: GetRandom and measured initrd PCR9 verified",), filesystem_ready],
    )]


def stop(child):
    if child is not None and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


for case, image, store, expected in cases:
    nvram = directory / f"{case}-vars.fd"
    shutil.copyfile(store, nvram)
    serial = directory / f"{case}.serial"
    stderr = directory / f"{case}.stderr"
    tpm = guest = None

    def matches(output):
        return all(any(marker in output for marker in group) for group in expected)

    with stderr.open("wb") as errors:
        try:
            devices = []
            if measured:
                state, socket = directory / "tpm-state", directory / "tpm-ctrl"
                state.mkdir(mode=0o700)
                tpm = subprocess.Popen([
                    "swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state},mode=0600",
                    "--ctrl", f"type=unixio,path={socket},mode=0600",
                ], stdout=subprocess.DEVNULL, stderr=errors)
                until = time.monotonic() + 3
                while not socket.exists():
                    if tpm.poll() is not None or time.monotonic() >= until:
                        raise SystemExit(f"private swtpm did not become ready: {stderr.read_text()}")
                    time.sleep(0.01)
                devices = [
                    "-chardev", f"socket,id=tpmsock,path={socket}",
                    "-tpmdev", "emulator,id=tpm0,chardev=tpmsock",
                    "-device", "tpm-tis,tpmdev=tpm0",
                ]
            guest = subprocess.Popen([
                "qemu-system-x86_64", "-machine", "q35,smm=on", "-cpu", "max",
                "-m", "512", "-display", "none", "-monitor", "none", "-no-reboot",
                "-net", "none", "-global", "driver=cfi.pflash01,property=secure,value=on",
                "-drive", f"if=pflash,format=raw,readonly=on,file={firmware}",
                "-drive", f"if=pflash,format=raw,file={nvram}",
                "-drive", f"format=raw,snapshot=on,file={directory / image}",
                "-serial", f"file:{serial}",
                *devices,
            ], stdout=subprocess.DEVNULL, stderr=errors)
            until = time.monotonic() + (90 if measured else 45)
            output = b""
            while guest.poll() is None and time.monotonic() < until:
                output = serial.read_bytes() if serial.exists() else b""
                if matches(output):
                    break
                time.sleep(0.05)
            if not matches(output) or (
                case not in {"accepted", "authenticated-measurement"}
                and re.search(br"admitted authenticated EFI capsule|Ruzt booting|rootsrv process created", output)
            ):
                raise SystemExit(f"{case}: expected {expected!r}\n{output.decode(errors='replace')}\n{stderr.read_text()}")
            if measured:
                def digest(label):
                    values = re.findall(rb"(?m)^" + label + rb": ([0-9a-f]{64})\r?$", output)
                    if len(values) != 1:
                        raise SystemExit(f"expected a single TPM digest for {label!r}\n{output.decode(errors='replace')}")
                    return bytes.fromhex(values[0].decode("ascii"))

                with (directory / "initrd").open("rb") as initrd:
                    expected_archive = hashlib.file_digest(initrd, "sha256").digest()
                if digest(b"TPM fixture initrd SHA-256") != expected_archive:
                    raise SystemExit("TPM fixture measured bytes other than the embedded archive")
                for register in [4, 7, 9]:
                    value = digest(f"TPM fixture PCR{register} SHA-256".encode())
                    if not any(value):
                        raise SystemExit(f"expected a nonzero measurement in PCR{register}")
            print(f"UEFI authentication: {case} passed", flush=True)
        finally:
            stop(guest)
            stop(tpm)
PY
