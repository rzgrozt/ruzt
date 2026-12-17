use super::*;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, TryRngCore};

const SCOPE: Scope = Scope {
    realm_id: [11; 16],
    volume_id: [7; 16],
    epoch: NonZeroU64::MIN,
};
const ENROLLED: Enrollment = Enrollment {
    volume_id: [7; 16],
    anchor_index: 0x0150_0020,
    seed_handle: 0x8100_0020,
    header_hash: [0x35; 32],
    anchor_policy: [0xa9; 32],
    recovery_permitted: true,
};

fn temporary_signer() -> SigningKey {
    let mut seed = [0; 32];
    OsRng.try_fill_bytes(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn signed(data: &[u8; SIGNED_BYTES], key: &SigningKey) -> [u8; RECORD_BYTES] {
    let mut result = [0; RECORD_BYTES];
    result[..SIGNED_BYTES].copy_from_slice(data);
    result[SIGNED_BYTES..].copy_from_slice(&key.sign(data).to_bytes());
    result
}

#[test]
fn approved_signer_returns_exact_separately_authorized_descriptor() {
    let signer = temporary_signer();
    let key = signer.verifying_key().to_bytes();
    let record = signed(&signing_bytes(SCOPE, ENROLLED).unwrap(), &signer);
    let verified = verify_detached(&record, &key, SCOPE).unwrap();
    assert_eq!(verified.scope(), SCOPE);
    assert_eq!(verified.descriptor(), ENROLLED);
    assert_eq!(verified.descriptor_bytes(), &ENROLLED.encode());

    let different = temporary_signer().verifying_key().to_bytes();
    assert_eq!(
        verify_detached(&record, &different, SCOPE).err(),
        Some(Error::Signature)
    );
}

#[test]
fn every_mutation_truncation_and_extension_is_refused() {
    let signer = temporary_signer();
    let key = signer.verifying_key().to_bytes();
    let record = signed(&signing_bytes(SCOPE, ENROLLED).unwrap(), &signer);
    for index in 0..RECORD_BYTES {
        let mut modified = record;
        modified[index] ^= 1;
        assert!(
            verify_detached(&modified, &key, SCOPE).is_err(),
            "accepted mutated byte {index}"
        );
        assert_eq!(
            verify_detached(&record[..index], &key, SCOPE).err(),
            Some(Error::Format)
        );
    }
    assert_eq!(
        verify_detached(&[0; RECORD_BYTES + 1], &key, SCOPE).err(),
        Some(Error::Format)
    );
    for end in 0..VERIFYING_KEY_BYTES {
        assert_eq!(
            verify_detached(&record, &key[..end], SCOPE).err(),
            Some(Error::Key)
        );
    }
    assert_eq!(
        verify_detached(&record, &[0; VERIFYING_KEY_BYTES + 1], SCOPE).err(),
        Some(Error::Key)
    );
    let mut weak = [0; VERIFYING_KEY_BYTES];
    weak[0] = 1; // Compressed neutral Edwards point.
    assert_eq!(
        verify_detached(&record, &weak, SCOPE).err(),
        Some(Error::Key)
    );
}

#[test]
fn valid_signature_does_not_authorize_an_old_epoch_other_realm_other_volume_or_invalid_descriptor()
{
    let signer = temporary_signer();
    let key = signer.verifying_key().to_bytes();
    let message = signing_bytes(SCOPE, ENROLLED).unwrap();
    let record = signed(&message, &signer);
    for wrong in [
        Scope {
            epoch: NonZeroU64::new(2).unwrap(),
            ..SCOPE
        },
        Scope {
            realm_id: [1; 16],
            ..SCOPE
        },
        Scope {
            volume_id: [3; 16],
            ..SCOPE
        },
    ] {
        assert_eq!(
            verify_detached(&record, &key, wrong).err(),
            Some(Error::Context)
        );
    }
    // Even a valid issuer cannot supply a nonexistent index or invalid recovery flags.
    let mut malformed = message;
    malformed[DESCRIPTOR_OFFSET + 96] = 2;
    assert_eq!(
        verify_detached(&signed(&malformed, &signer), &key, SCOPE).err(),
        Some(Error::Descriptor)
    );
    let no_index = Enrollment {
        anchor_index: 0,
        ..ENROLLED
    };
    assert_eq!(signing_bytes(SCOPE, no_index), Err(Error::Descriptor));
}

#[test]
fn independently_signed_openssl_enrollment_is_accepted() {
    // Detached signature generated independently using OpenSSL Ed25519 via
    // Python cryptography; only its public key and signature are retained.
    let public = [
        0x1e, 0x66, 0x56, 0xc6, 0x59, 0xb4, 0x75, 0xbc, 0x6d, 0xa1, 0xcd, 0x36, 0x5b, 0x14, 0x44,
        0x3f, 0x58, 0xe8, 0x16, 0xf8, 0xb3, 0x97, 0x10, 0x63, 0x6f, 0x7a, 0x3a, 0xa5, 0xd2, 0xc7,
        0xdc, 0xd2,
    ];
    let sig = [
        0x0c, 0x2c, 0x08, 0xbd, 0x2d, 0xd4, 0xd6, 0x54, 0x03, 0x3d, 0x10, 0xea, 0x3e, 0x2d, 0x4c,
        0x52, 0x9e, 0x23, 0xf2, 0x63, 0xaf, 0x33, 0x3b, 0x02, 0x87, 0xf5, 0xb1, 0xd5, 0xdd, 0xd8,
        0x4f, 0x20, 0x73, 0xb0, 0x0a, 0x7a, 0x1b, 0x39, 0x60, 0x2b, 0x1c, 0xd4, 0xf2, 0x75, 0x49,
        0x40, 0xdb, 0x2a, 0x75, 0xe6, 0xd3, 0x8c, 0x0e, 0x2f, 0x88, 0x4d, 0x15, 0x9f, 0x60, 0x6a,
        0xe2, 0xca, 0xdc, 0x08,
    ];
    let mut record = [0u8; RECORD_BYTES];
    record[..SIGNED_BYTES].copy_from_slice(&signing_bytes(SCOPE, ENROLLED).unwrap());
    record[SIGNED_BYTES..].copy_from_slice(&sig);
    assert_eq!(
        verify_detached(&record, &public, SCOPE)
            .unwrap()
            .descriptor(),
        ENROLLED
    );
}
