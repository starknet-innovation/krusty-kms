//! Starknet L1 key and address checks. `tests/fixtures/l1_account_vectors.json`
//! is the output of `tools/l1-account-vectors.rs`, run in the network's
//! `ledger_core` crate. Its tag 2 rows wait for that scheme.

use super::*;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

const VECTORS: &str = include_str!("../../tests/fixtures/l1_account_vectors.json");
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SCHEME: L1Scheme = L1Scheme::SlhDsaSha2_128s;

#[derive(Deserialize)]
struct Vector {
    tag: u8,
    seed: String,
    tx_hash: String,
    public_key: String,
    address: String,
    authorization_sha256: String,
}

fn bytes<const L: usize>(hex_text: &str) -> [u8; L] {
    hex::decode(hex_text)
        .expect("fixture hex")
        .try_into()
        .expect("fixture length")
}

/// The fixture's rows for the schemes built here.
fn vectors() -> Vec<(L1Scheme, Vector)> {
    let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors.len(), 4);
    let known: Vec<_> = vectors
        .into_iter()
        .filter_map(|vector| Some((L1Scheme::from_tag(vector.tag).ok()?, vector)))
        .collect();
    assert_eq!(known.len(), 2);
    known
}

#[test]
fn the_tag_round_trips_and_unknown_tags_fail() {
    assert_eq!(L1Scheme::from_tag(1).unwrap(), SCHEME);
    assert_eq!(SCHEME.tag(), 1);
    for tag in [0, 2, 0xff] {
        assert!(matches!(
            L1Scheme::from_tag(tag),
            Err(KmsError::InvalidDerivationPath(_))
        ));
    }
}

/// A scheme's name is its key derivation label, so it must not move.
#[test]
fn the_scheme_name_is_pinned() {
    assert_eq!(SCHEME.name(), "SLH-DSA-SHA2-128s");
}

#[test]
fn keys_and_addresses_match_the_reference() {
    for (scheme, vector) in vectors() {
        let key = scheme.keygen(&bytes(&vector.seed)).unwrap();
        let public_key: [u8; L1_PUBLIC_KEY_BYTES] = bytes(&vector.public_key);
        assert_eq!(key.public_key(), public_key, "{scheme:?} key");
        assert_eq!(hex::encode(l1_address(scheme, &public_key)), vector.address);
    }
}

/// Nothing public signs yet, but the SHA-2 suite already carries `PRF_msg`
/// and `H_msg`. This holds them to the reference signatures meanwhile.
#[test]
fn signatures_match_the_reference() {
    for (scheme, vector) in vectors() {
        let key = scheme.keygen(&bytes(&vector.seed)).unwrap();
        let context = b"SNPQ/TX-AUTHORIZATION/v0";
        let message = [
            &[0, context.len() as u8][..],
            context,
            &bytes::<32>(&vector.tx_hash),
        ]
        .concat();
        assert_eq!(key.scheme(), scheme);
        let signature = key.sign(&message).unwrap();
        let authorization = [
            &[scheme.tag()][..],
            &key.public_key(),
            signature.as_flattened(),
        ]
        .concat();
        assert_eq!(
            hex::encode(Sha256::digest(&authorization)),
            vector.authorization_sha256,
            "{scheme:?} signature"
        );
    }
}

#[test]
fn account_index_must_be_below_two_to_the_31() {
    let seed = [1u8; 64];
    assert!(matches!(
        l1_public_key_from_seed(&seed, SCHEME, MAX_ACCOUNT_INDEX + 1),
        Err(KmsError::InvalidDerivationPath(_))
    ));
    assert!(l1_public_key_from_seed(&seed, SCHEME, MAX_ACCOUNT_INDEX).is_ok());
}

#[test]
fn a_seed_must_be_64_bytes() {
    for length in [0, 32, 63, 65] {
        assert!(matches!(
            l1_public_key_from_seed(&vec![1u8; length], SCHEME, 0),
            Err(KmsError::InvalidPrivateKey(_))
        ));
    }
}

#[test]
fn keys_differ_by_index() {
    let seed = [2u8; 64];
    let key = |index| l1_public_key_from_seed(&seed, SCHEME, index).unwrap();
    // PK.seed comes from the keygen seed, so it differs too, not only PK.root.
    assert_ne!(key(0)[..N], key(1)[..N]);
}

/// The derivation mapping is a compatibility contract: these keys must not
/// move. Recorded from this implementation for the BIP-39 test mnemonic, and
/// reproduced in full with Python's `hashlib` and `hmac` for the derivation
/// and OpenSSL 4.1.1 for the key generation.
#[test]
fn derivation_from_the_test_mnemonic_is_pinned() {
    let expected = [
        (
            None,
            0,
            "137f7e299bdc487b973a52dffab0bcfdc72a14198f5a951faa70e3c8ef340562",
        ),
        (
            None,
            1,
            "d773286dc233a4f81ed4231c63bafa41b1e570c55daed58c9fa96243164a03bb",
        ),
        (
            Some("TREZOR"),
            0,
            "c8c9e4a980527979f4a0198a4d8f6f83a13334117fc0eabcf0a65a9894c3f973",
        ),
    ];
    for (passphrase, index, public_key) in expected {
        let derived = l1_public_key(MNEMONIC, passphrase, SCHEME, index).unwrap();
        assert_eq!(hex::encode(derived), public_key, "index {index}");
    }
    assert!(l1_public_key("not a mnemonic", None, SCHEME, 0).is_err());
}
