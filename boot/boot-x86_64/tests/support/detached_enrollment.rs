//! Offline issuer for a newly generated fixture signing key. Only its public
//! raw key, realm, volume and pinned epoch are enrolled before measured boot.
//! The detached record is signed later, after the actual TPM policy is known.
use rand_core::{OsRng, TryRngCore};
use ruzt_abi::trust::Enrollment;
use ruzt_enrollment::{signing_bytes, Scope, RECORD_BYTES, SIGNED_BYTES};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    num::NonZeroU64,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub(super) const BLOCK_BYTES: usize = ruzt_volume::BLOCK_BYTES;
pub(super) const EPOCH: u64 = 1;
const PKIX_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(super) struct Issuer {
    key: PathBuf,
    pub key_bytes: [u8; 32],
    pub scope: Scope,
}

impl Issuer {
    pub(super) fn new(directory: &Path, volume_id: [u8; 16]) -> Self {
        let key = directory.join("ephemeral-enrollment-authority.pem");
        let result = Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-out"])
            .arg(&key)
            .output()
            .expect("require OpenSSL for isolated enrollment issuer");
        assert!(result.status.success(), "generate fixture signing key");
        let result = Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&key)
            .args(["-pubout", "-outform", "DER"])
            .output()
            .expect("derive fixture public Ed25519 key");
        assert!(result.status.success(), "read fixture public key");
        assert_eq!(result.stdout.len(), 44, "canonical Ed25519 SPKI");
        assert_eq!(result.stdout[..12], PKIX_ED25519_PREFIX);
        let mut realm_id = [0; 16];
        OsRng
            .try_fill_bytes(&mut realm_id)
            .expect("private fixture entropy");
        assert_ne!(realm_id, [0; 16]);
        Self {
            key,
            key_bytes: result.stdout[12..].try_into().unwrap(),
            scope: Scope {
                realm_id,
                volume_id,
                epoch: NonZeroU64::new(EPOCH).unwrap(),
            },
        }
    }

    pub(super) fn issue(self, enrollment: Enrollment) -> [u8; RECORD_BYTES] {
        let prefix = signing_bytes(self.scope, enrollment).expect("valid enrolled fixture scope");
        let source = self
            .key
            .with_file_name("detached-enrollment-public-message");
        fs::write(&source, prefix).unwrap();
        let result = Command::new("openssl")
            .args(["pkeyutl", "-sign", "-rawin", "-inkey"])
            .arg(&self.key)
            .arg("-in")
            .arg(source)
            .output()
            .expect("sign the fixed-width detached public descriptor");
        // Only the public record may leave this issuer.
        fs::remove_file(&self.key).expect("retire temporary fixture signing key");
        assert!(result.status.success(), "sign real measured TPM policy");
        assert_eq!(result.stdout.len(), 64, "raw PureEd25519 signature");
        let mut record = [0; RECORD_BYTES];
        record[..SIGNED_BYTES].copy_from_slice(&prefix);
        record[SIGNED_BYTES..].copy_from_slice(&result.stdout);
        record
    }
}

pub(super) fn wrap(record: [u8; RECORD_BYTES]) -> [u8; BLOCK_BYTES] {
    let mut media = [0; BLOCK_BYTES];
    media[..RECORD_BYTES].copy_from_slice(&record);
    media
}

pub(super) fn header_digest(header: &[u8]) -> [u8; 32] {
    let mut command = Command::new("openssl")
        .args(["dgst", "-sha256", "-binary"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("hash enrolled wrapped Header");
    command.stdin.take().unwrap().write_all(header).unwrap();
    let output = command.wait_with_output().unwrap();
    assert!(output.status.success());
    output.stdout.try_into().expect("SHA-256 produces 32 bytes")
}

pub(super) fn put(path: &Path, expected_blocks: u64, contents: &[u8; BLOCK_BYTES]) {
    let mut file = OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(last_block(&file, expected_blocks)))
        .unwrap();
    file.write_all(contents).unwrap();
    file.sync_all().unwrap();
}

pub(super) fn get(path: &Path, expected_blocks: u64) -> [u8; BLOCK_BYTES] {
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(last_block(&file, expected_blocks)))
        .unwrap();
    let mut contents = [0; BLOCK_BYTES];
    file.read_exact(&mut contents).unwrap();
    contents
}

fn last_block(file: &File, expected_blocks: u64) -> u64 {
    let info = file.metadata().unwrap();
    assert!(expected_blocks > 2 && info.is_file());
    let len = expected_blocks.checked_mul(BLOCK_BYTES as u64).unwrap();
    assert_eq!(info.len(), len, "only the exact disposable fixture image");
    len - BLOCK_BYTES as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_public_sidecar_keeps_header_and_tree_bytes_intact() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("fixture-data");
        let bytes = [0x40; BLOCK_BYTES * 3];
        fs::write(&path, bytes).unwrap();
        let block = wrap([0x57; RECORD_BYTES]);
        put(&path, 3, &block);
        assert_eq!(get(&path, 3), block);
        assert_eq!(
            fs::read(&path).unwrap()[..BLOCK_BYTES * 2],
            bytes[..BLOCK_BYTES * 2]
        );
        assert!(block[RECORD_BYTES..].iter().all(|b| *b == 0));
    }

    #[test]
    #[ignore = "requires OpenSSL, uses only a new ephemeral Ed25519 key"]
    fn issuer_produces_a_record_accepted_by_the_same_strict_verifier() {
        let temp = tempfile::tempdir().unwrap();
        let issuer = Issuer::new(temp.path(), [0x42; 16]);
        let pin = issuer.key_bytes;
        let descriptor = Enrollment {
            volume_id: issuer.scope.volume_id,
            anchor_index: 0x0150_0020,
            seed_handle: 0x8100_0020,
            header_hash: header_digest(b"fixture wrapped Header"),
            anchor_policy: [0x77; 32],
            recovery_permitted: false,
        };
        let scope = issuer.scope;
        let mut record = issuer.issue(descriptor);
        assert!(ruzt_enrollment::verify_detached(&record, &pin, scope).is_ok());
        record[RECORD_BYTES - 1] ^= 1;
        assert!(matches!(
            ruzt_enrollment::verify_detached(&record, &pin, scope),
            Err(ruzt_enrollment::Error::Signature)
        ));
    }
}
