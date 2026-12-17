extern crate std;
use super::*;
use rand_core::OsRng;
use std::vec;

fn nonzero(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn position(generation: u64, index: u64) -> Position {
    Position {
        generation: nonzero(generation),
        index,
    }
}

#[test]
fn unlock_requires_both_normal_factors_and_allows_independent_offline_recovery() {
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let id = master.volume_id();
    let mut scratch = vec![ScratchBlock::new(); KDF_BLOCKS];
    let mut tpm = Zeroizing::new([0; 32]);
    rand_core::TryRngCore::try_fill_bytes(&mut OsRng, tpm.as_mut()).unwrap();
    let normal = NormalKey::derive(id, b"test passphrase", &tpm, &mut scratch).unwrap();
    assert!(scratch
        .iter()
        .all(|block| block.as_ref().iter().all(|&word| word == 0)));
    let recovery = RecoveryKey::generate(&mut OsRng).unwrap();
    let header = Header::build(&master, &normal, &recovery).unwrap();
    let reopened = Header::from_bytes(header.as_bytes()).unwrap();
    let (_, wrapped) = master.create_file_key(nonzero(13), &mut OsRng).unwrap();
    assert!(reopened
        .unlock_normal(&normal)
        .unwrap()
        .open_file_key(nonzero(13), &wrapped)
        .is_ok());
    let restored = RecoveryKey::from_backup(Zeroizing::new(*recovery.backup_bytes()));
    assert!(reopened
        .unlock_recovery(id, &restored)
        .unwrap()
        .open_file_key(nonzero(13), &wrapped)
        .is_ok());

    let other_pass = NormalKey::derive(id, b"wrong passphrase", &tpm, &mut scratch).unwrap();
    assert_eq!(
        reopened.unlock_normal(&other_pass).err(),
        Some(Error::Authentication)
    );
    tpm[0] ^= 1;
    let other_tpm = NormalKey::derive(id, b"test passphrase", &tpm, &mut scratch).unwrap();
    assert_eq!(
        reopened.unlock_normal(&other_tpm).err(),
        Some(Error::Authentication)
    );
    assert!(reopened
        .unlock_recovery(id, &RecoveryKey::generate(&mut OsRng).unwrap())
        .is_err());
    let mut other_id = id;
    other_id[4] ^= 1;
    assert!(reopened.unlock_recovery(other_id, &recovery).is_err());

    // Damage outside a selected slot must still reject that otherwise valid path.
    for i in 0..HEADER_BYTES {
        let mut bad = *header.as_bytes();
        bad[i] ^= 1;
        let bad = Header::from_bytes(&bad).unwrap();
        assert!(
            bad.unlock_normal(&normal).is_err(),
            "normal unwrap accepted mutated byte {i}"
        );
        assert!(
            bad.unlock_recovery(id, &recovery).is_err(),
            "recovery accepted mutated byte {i}"
        );
    }
    for end in 0..HEADER_BYTES {
        assert!(Header::from_bytes(&header.as_bytes()[..end]).is_err());
    }
    assert!(Header::from_bytes(&[0; HEADER_BYTES + 1]).is_err());
    assert!(NormalKey::derive(id, b"x", &tpm, &mut scratch[..KDF_BLOCKS - 1]).is_err());
}

#[test]
fn file_keys_bound_to_volume_and_object() {
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let other = MasterKey::generate(&mut OsRng).unwrap();
    let (key, wrapped) = master.create_file_key(nonzero(123), &mut OsRng).unwrap();
    let at = position(12, 0);
    let mut record = *b"document bytes";
    let tag = key.seal_chunk(at, &mut record).unwrap();
    assert!(other.open_file_key(nonzero(123), &wrapped).is_err());
    assert!(master.open_file_key(nonzero(124), &wrapped).is_err());
    for i in 0..WRAPPED_BYTES {
        let mut bad = wrapped;
        bad[i] ^= 1;
        assert!(master.open_file_key(nonzero(123), &bad).is_err());
    }
    master
        .open_file_key(nonzero(123), &wrapped)
        .unwrap()
        .open_chunk(at, &tag, &mut record)
        .unwrap();
    assert_eq!(&record, b"document bytes");
}

#[test]
fn rejected_chunks_do_not_disclose_partial_plaintext() {
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let (key, _) = master.create_file_key(nonzero(5), &mut OsRng).unwrap();
    let at = position(16, 3);
    for len in [0, 1, 15, 16, 17, 4096] {
        let mut buf = vec![0xb5; len];
        let tag = key.seal_chunk(at, &mut buf).unwrap();
        for bad_pos in [position(15, 3), position(16, 4)] {
            let mut bad = buf.clone();
            assert_eq!(
                key.open_chunk(bad_pos, &tag, &mut bad),
                Err(Error::Authentication)
            );
            assert!(bad.iter().all(|&b| b == 0));
        }
        if len != 0 {
            let mut truncated = buf[..len - 1].to_vec();
            assert!(key.open_chunk(at, &tag, &mut truncated).is_err());
            let mut torn = buf.clone();
            torn[len - 1] ^= 1;
            assert!(key.open_chunk(at, &tag, &mut torn).is_err());
        }
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(key.open_chunk(at, &bad, &mut buf.clone()).is_err());
        key.open_chunk(at, &tag, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0xb5));
    }
    let mut large = vec![0; RECORD_MAX + 1];
    assert_eq!(key.seal_chunk(at, &mut large), Err(Error::Bounds));
    assert_eq!(key.open_chunk(at, &[0; 16], &mut large), Err(Error::Bounds));
}

#[test]
fn retried_generation_binds_exact_record_via_authenticated_parent_tag() {
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let (key, _) = master.create_file_key(nonzero(3), &mut OsRng).unwrap();
    let at = position(11, 7);
    let mut abandoned = *b"one version";
    let mut committed = *b"new version";
    let old_tag = key.seal_chunk(at, &mut abandoned).unwrap();
    let current_tag = key.seal_chunk(at, &mut committed).unwrap();
    assert_ne!(current_tag, old_tag);
    assert!(key.open_chunk(at, &current_tag, &mut abandoned).is_err());
    key.open_chunk(at, &current_tag, &mut committed).unwrap();
    // The response to an identical retry is deterministic by design.
    assert_eq!(key.seal_chunk(at, &mut committed).unwrap(), current_tag);
}

#[test]
fn catalog_checkpoints_and_snapshot_metadata_are_not_interchangeable() {
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let mut payload = *b"document name and its wrapped key go here";
    let at = position(1, 2);
    let tag = master
        .seal_metadata(Metadata::Catalog, at, &mut payload)
        .unwrap();
    for kind in [Metadata::Checkpoint, Metadata::Snapshots] {
        assert!(master
            .open_metadata(kind, at, &tag, &mut payload.clone())
            .is_err());
    }
    assert!(master
        .open_metadata(
            Metadata::Catalog,
            position(2, 2),
            &tag,
            &mut payload.clone()
        )
        .is_err());
    master
        .open_metadata(Metadata::Catalog, at, &tag, &mut payload)
        .unwrap();
    assert_eq!(&payload, b"document name and its wrapped key go here");
}

#[test]
fn public_openssl_keyring_interop_vector() {
    // Public counter-pattern inputs, strictly test-only. Independently generated with
    // OpenSSL via Python cryptography (AES-SIV and Argon2id with its secret input).
    let id = core::array::from_fn(|i| i as u8);
    let tpm = core::array::from_fn(|i| i as u8);
    let master = MasterKey {
        id,
        key: Zeroizing::new(core::array::from_fn(|i| i as u8)),
    };
    let recovery = RecoveryKey::from_backup(Zeroizing::new(core::array::from_fn(|i| 64 + i as u8)));
    let mut scratch = vec![ScratchBlock::new(); KDF_BLOCKS];
    let normal =
        NormalKey::derive(id, b"interoperability fixture (public)", &tpm, &mut scratch).unwrap();
    let header = Header::build(&master, &normal, &recovery).unwrap();
    let expected = concat!(
        "525a5345414c3031000102030405060708090a0b0c0d0e0f",
        "a52c48da53b29bef818c027052e179fb65484c3071362c780d70801c44d60cea",
        "98eefb75d45a5d890ab024d5f7ebaa1afb0b2dcb97227aa8b780bbb994dfdc",
        "f1e9045d1783c29422049ffb8de60b3c935094f18669cec534072e3d994543845",
        "4a8b2c0c63339ddf59dab2c78eff9571660e060e21772bb40e0071709d7d95bc",
        "2028e6e4987000be01f4c19744a6f4d4e43a9ea154cb12dea45591d65703a6f",
        "d358ff04d3d3bc9dc088cc66e488cdf02a"
    );
    assert_eq!(expected.len(), HEADER_BYTES * 2);
    for (i, byte) in header.as_bytes().iter().enumerate() {
        assert_eq!(
            *byte,
            u8::from_str_radix(&expected[i * 2..i * 2 + 2], 16).unwrap()
        );
    }
}

#[test]
fn no_entropy_provider_means_no_provisioning() {
    // Fail mid-fill as a real backend may: no partially filled secret may escape.
    struct Unavailable;
    impl rand_core::TryRngCore for Unavailable {
        type Error = core::fmt::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(core::fmt::Error)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(core::fmt::Error)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst[0] = 1;
            Err(core::fmt::Error)
        }
    }
    impl TryCryptoRng for Unavailable {}
    assert_eq!(
        MasterKey::generate(&mut Unavailable).err(),
        Some(Error::Entropy)
    );
    assert_eq!(
        RecoveryKey::generate(&mut Unavailable).err(),
        Some(Error::Entropy)
    );
    let m = MasterKey::generate(&mut OsRng).unwrap();
    assert_eq!(
        m.create_file_key(nonzero(1), &mut Unavailable).err(),
        Some(Error::Entropy)
    );
}

#[test]
fn interrupted_three_level_publication_never_opens_a_mixed_generation() {
    // Memory-only protocol composition fixture, not a disk flush or real TPM test.
    // The trusted anchor commits to a root tag; each verified parent supplies the
    // exact tag for its child. Retrying at the SAME generation is intentional.
    #[derive(Clone, Copy)]
    struct Tree {
        root: [u8; 16],
        catalog: [u8; 16],
        data: [u8; 16],
    }
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let (file, _) = master.create_file_key(nonzero(7), &mut OsRng).unwrap();
    let at = position(13, 0);
    let write = |mut data: [u8; 16]| {
        let mut catalog = file.seal_chunk(at, &mut data).unwrap();
        let mut root = master
            .seal_metadata(Metadata::Catalog, at, &mut catalog)
            .unwrap();
        let anchor = master
            .seal_metadata(Metadata::Checkpoint, at, &mut root)
            .unwrap();
        (
            Tree {
                root,
                catalog,
                data,
            },
            anchor,
        )
    };
    let read = |mut tree: Tree, anchor| {
        master.open_metadata(Metadata::Checkpoint, at, &anchor, &mut tree.root)?;
        master.open_metadata(Metadata::Catalog, at, &tree.root, &mut tree.catalog)?;
        file.open_chunk(at, &tree.catalog, &mut tree.data)?;
        Ok::<_, Error>(tree.data)
    };
    let (old, old_anchor) = write(*b"public fixture A");
    let (new, new_anchor) = write(*b"public fixture B");
    for mask in 0..16 {
        let tree = Tree {
            root: if mask & 1 == 0 { old.root } else { new.root },
            catalog: if mask & 2 == 0 {
                old.catalog
            } else {
                new.catalog
            },
            data: if mask & 4 == 0 { old.data } else { new.data },
        };
        let anchor = if mask & 8 == 0 {
            old_anchor
        } else {
            new_anchor
        };
        let expected = match mask {
            0 => Ok(*b"public fixture A"),
            15 => Ok(*b"public fixture B"),
            _ => Err(Error::Authentication),
        };
        assert_eq!(read(tree, anchor), expected, "torn set {mask}");
    }
}
