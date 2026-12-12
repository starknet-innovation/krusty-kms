//! Starknet L1 signer checks. `tests/fixtures/l1_account_vectors.json` is the
//! output of `tools/l1-account-vectors.rs`, run in the network's `ledger_core`
//! crate. An authorization is compared through its SHA-256. The tag 2 rows wait for
//! that scheme.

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
fn authorization_lengths_are_pinned() {
    assert_eq!(SCHEME.signature_bytes(), 7_856);
    assert_eq!(SCHEME.authorization_bytes(), 7_889);
    assert_eq!(L1_MAX_AUTHORIZATION_BYTES, 7_889);
}

#[test]
fn keys_addresses_and_authorizations_match_the_reference() {
    for (scheme, vector) in vectors() {
        let key = scheme.keygen(&bytes(&vector.seed)).unwrap();
        let public_key: [u8; L1_PUBLIC_KEY_BYTES] = bytes(&vector.public_key);
        assert_eq!(key.public_key(), public_key, "{scheme:?} key");
        assert_eq!(key.scheme(), scheme);
        assert_eq!(hex::encode(l1_address(scheme, &public_key)), vector.address);
        let tx_hash = bytes(&vector.tx_hash);
        let authorization = authorize(&key, &tx_hash).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&authorization)),
            vector.authorization_sha256,
            "{scheme:?} authorization"
        );
        assert!(l1_verify_tx(&authorization, &tx_hash).unwrap());
    }
}

/// One authorization serves every check: a 128s signature is the slow part
/// of this module's tests.
#[test]
fn an_authorization_verifies_and_anything_else_is_refused() {
    let seed = [7u8; 64];
    let tx_hash = [0x5a; L1_TX_HASH_BYTES];
    fn refused(bytes: &[u8], hash: &[u8; L1_TX_HASH_BYTES]) -> bool {
        !l1_verify_tx(bytes, hash).unwrap()
    }
    let authorization = l1_authorize_tx_from_seed(&seed, SCHEME, 0, &tx_hash).unwrap();
    assert_eq!(authorization.len(), SCHEME.authorization_bytes());
    assert_eq!(authorization[0], SCHEME.tag());
    let public_key = l1_public_key_from_seed(&seed, SCHEME, 0).unwrap();
    assert_eq!(authorization[1..33], public_key);
    assert!(l1_verify_tx(&authorization, &tx_hash).unwrap());

    let mut other_hash = tx_hash;
    other_hash[31] ^= 1;
    assert!(refused(&authorization, &other_hash));
    for at in [1, 17, 33, 200, authorization.len() - 1] {
        let mut tampered = authorization.clone();
        tampered[at] ^= 1;
        assert!(refused(&tampered, &tx_hash), "byte {at}");
    }
    assert!(refused(&authorization[..authorization.len() - 1], &tx_hash));
    assert!(refused(
        &[authorization.clone(), vec![0]].concat(),
        &tx_hash
    ));
    let mut garbage = vec![0xa7; SCHEME.authorization_bytes()];
    garbage[0] = SCHEME.tag();
    assert!(refused(&garbage, &tx_hash));
    assert!(refused(&[], &tx_hash));
    assert!(refused(&[SCHEME.tag()], &tx_hash));

    // No scheme has another tag: never `Ok(true)`.
    for tag in (0..=u8::MAX).filter(|&tag| tag != SCHEME.tag()) {
        let mut retagged = authorization.clone();
        retagged[0] = tag;
        assert!(!matches!(l1_verify_tx(&retagged, &tx_hash), Ok(true)));
    }
}

/// "Cannot be checked here" is an error, not `false`: a wallet must not call
/// a valid authorization under a scheme this build does not know invalid.
#[test]
fn an_unknown_tag_is_an_error_not_a_refusal() {
    let tx_hash = [0; L1_TX_HASH_BYTES];
    for length in [1, 40, 7_889] {
        assert!(matches!(
            l1_verify_tx(&vec![9; length], &tx_hash),
            Err(KmsError::InvalidDerivationPath(_))
        ));
    }
}

#[test]
fn signing_is_deterministic() {
    let seed = [8u8; 64];
    let sign = |hash| l1_authorize_tx_from_seed(&seed, SCHEME, 0, hash).unwrap();
    assert_eq!(sign(&[1; 32]), sign(&[1; 32]));
    assert_ne!(sign(&[1; 32]), sign(&[2; 32]));
}

/// The entry point a wallet calls, pinned end to end. OpenSSL gives the same
/// key and authorization from the derived keygen seed (see the tool's header).
#[test]
fn an_authorization_from_the_test_mnemonic_is_pinned() {
    let tx_hash = [0x11; L1_TX_HASH_BYTES];
    let authorization = l1_authorize_tx(MNEMONIC, None, SCHEME, 0, &tx_hash).unwrap();
    assert_eq!(
        authorization[1..33],
        l1_public_key(MNEMONIC, None, SCHEME, 0).unwrap()
    );
    assert_eq!(
        hex::encode(Sha256::digest(&authorization)),
        "15b0c36f6ceaf5725ed67cf52167f61d8dbeca63b3877027c4b74474b774c70c"
    );
    assert!(l1_verify_tx(&authorization, &tx_hash).unwrap());
    assert!(l1_authorize_tx("not a mnemonic", None, SCHEME, 0, &tx_hash).is_err());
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
