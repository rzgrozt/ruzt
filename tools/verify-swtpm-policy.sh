#!/usr/bin/env bash
# Linux-only integration fixture. No pass-through backend or system TPM access.
set -euo pipefail
[[ $# == 1 && -f "$1" ]] || { echo "Usage: $0 KERNEL_OR_FIXTURE_IMAGE" >&2; exit 2; }
sha=$(sha256sum -- "$1"); sha=${sha%% *}
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/ruzt-tpm.XXXXXX")
pid=""
cleanup() {
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
mkdir state
export TPM2TOOLS_TCTI="swtpm:path=$PWD/tpm"
start() {
    swtpm socket --tpm2 --tpmstate dir="$PWD/state",mode=0600 \
        --server type=unixio,path="$PWD/tpm",mode=0600 \
        --ctrl type=unixio,path="$PWD/tpm.ctrl",mode=0600 --flags not-need-init,startup-clear 2>swtpm.stderr &
    pid=$!
    for _ in {1..100}; do
        [[ -S tpm && -S tpm.ctrl ]] && return 0
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.03
    done
    return 1
}
reboot() {
    kill "$pid"
    wait "$pid" || true
    pid=""
    [[ ! -S tpm && ! -S tpm.ctrl ]] || { echo "swtpm failed to drop socket" >&2; exit 1; }
    start
}

# Only the two private Unix sockets above are addressed, even if /dev/tpm0 exists.
start
tpm2_getrandom 32 -o platform.secret
tpm2_getrandom 16 -o volume.id
tpm2_getrandom 32 -o nv.auth
tpm2_pcrextend "9:sha256=$sha"
tpm2_pcrread sha256:9 -o enrolled.pcr > /dev/null
tpm2_createpolicy --policy-pcr -l sha256:9 -f enrolled.pcr -L pcr.policy > /dev/null
tpm2_createprimary -C o -G rsa -c primary.ctx >/dev/null
# adminWithPolicy-style data object: no user password bypass, only policy session.
tpm2_create -C primary.ctx -L pcr.policy -a 'fixedtpm|fixedparent' \
    -i platform.secret -u secret.pub -r secret.priv > /dev/null
tpm2_flushcontext -t

# Protect one complete 48-byte commitment per write (no partial sub-write), not just a counter.
idx=0x01500020
tpm2_nvdefine "$idx" -C o -s 48 -p file:nv.auth -a 'authread|authwrite|writeall' >/dev/null
for seq in 1 2; do
    printf 'RZV1ANC\0' > "root.$seq"
    cat volume.id >> "root.$seq"
    printf '%b' "\\x0${seq}\\0\\0\\0\\0\\0\\0\\0" >> "root.$seq"
    tpm2_getrandom 16 -o tag
    cat tag >> "root.$seq"
    [[ $(stat -c %s -- "root.$seq") == 48 ]]
    tpm2_nvwrite "$idx" -C "$idx" -P file:nv.auth -i "root.$seq" >/dev/null
done

reboot
tpm2_nvread "$idx" -C "$idx" -P file:nv.auth -s 48 -o trusted.anchor >/dev/null
cmp -s trusted.anchor root.2
if cmp -s trusted.anchor root.1; then echo "stale complete root was accepted" >&2; exit 1; fi
printf 'swtpm: full NV commitment survived process restart; stale root differs\n'

# Repeat the measurement from a cleared PCR in a new emulated boot.
tpm2_pcrextend "9:sha256=$sha"
tpm2_createprimary -C o -G rsa -c primary.ctx >/dev/null
tpm2_load -C primary.ctx -u secret.pub -r secret.priv -c secret.ctx >/dev/null
tpm2_flushcontext -t
tpm2_startauthsession --policy-session -S policy.ctx
tpm2_policypcr -S policy.ctx -l sha256:9 >/dev/null
tpm2_unseal -c secret.ctx -p session:policy.ctx -o unsealed.secret
cmp -s platform.secret unsealed.secret
tpm2_flushcontext policy.ctx
tpm2_flushcontext -t
printf 'swtpm: recreated measured PCR policy unsealed the original random platform secret\n'

# Modifying measurement creates a different TPM-enforced policy even though the sealed
# blob and storage files are identical. The return code must reject access.
tpm2_getrandom 32 -o other.digest
other=$(od -An -v -tx1 other.digest | tr -d ' \n')
tpm2_pcrextend "9:sha256=$other"
tpm2_startauthsession --policy-session -S changed.ctx
tpm2_policypcr -S changed.ctx -l sha256:9 >/dev/null
if tpm2_unseal -c secret.ctx -p session:changed.ctx -o rejected.secret 2> changed.log; then
    echo "changed PCR unexpectedly unsealed secret" >&2
    exit 1
fi
# A transport or context failure is not success: require a real TPM 'policy fail'.
grep -Eqi 'policy (check )?fail' changed.log || { cat changed.log >&2; exit 1; }
[[ ! -s rejected.secret ]]
printf 'swtpm: TPM rejected the unseal with a changed PCR\n'
