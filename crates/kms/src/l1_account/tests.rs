//! Starknet L1 signer checks. `tests/fixtures/l1_account_vectors.json` is the
//! output of `tools/l1-account-vectors.rs`, run in the network's `ledger_core`
//! crate. An authorization is compared through its SHA-256.

use super::*;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

const VECTORS: &str = include_str!("../../tests/fixtures/l1_account_vectors.json");
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SCHEMES: [L1Scheme; 4] = L1Scheme::ALL;
/// The scheme of the checks that do not depend on one: its hash is the faster.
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

fn vectors() -> Vec<(L1Scheme, Vector)> {
    let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors.len(), 4);
    vectors
        .into_iter()
        .map(|vector| (L1Scheme::from_tag(vector.tag).unwrap(), vector))
        .collect()
}

#[test]
fn tags_round_trip_and_unknown_tags_fail() {
    let tags = [
        (1, L1Scheme::SlhDsaSha2_128s),
        (2, L1Scheme::SlhBlake2s128s),
        (3, L1Scheme::SlhBlake2s128f),
        (4, L1Scheme::SlhDsaSha2_128f),
    ];
    assert_eq!(tags.map(|(_, scheme)| scheme), SCHEMES);
    for (tag, scheme) in tags {
        assert_eq!(L1Scheme::from_tag(tag).unwrap(), scheme);
        assert_eq!(scheme.tag(), tag);
    }
    for tag in [0, 5, 0xff] {
        assert!(matches!(
            L1Scheme::from_tag(tag),
            Err(KmsError::InvalidDerivationPath(_))
        ));
    }
    // `L1Scheme::ALL`, which the longest authorization is taken over, misses
    // no scheme a tag names.
    let named = (0..=u8::MAX).filter(|tag| L1Scheme::from_tag(*tag).is_ok());
    assert_eq!(named.count(), L1Scheme::ALL.len());
}

/// A scheme's name is its key derivation label, so it must not move.
#[test]
fn scheme_names_are_pinned() {
    let names = SCHEMES.map(L1Scheme::name);
    assert_eq!(
        names,
        [
            "SLH-DSA-SHA2-128s",
            "SLH-BLAKE2s-128s",
            "SLH-BLAKE2s-128f",
            "SLH-DSA-SHA2-128f"
        ]
    );
}

#[test]
fn authorization_lengths_are_pinned() {
    for (scheme, signature_bytes) in SCHEMES.into_iter().zip([7_856, 7_856, 17_088, 17_088]) {
        assert_eq!(scheme.signature_bytes(), signature_bytes);
        assert_eq!(scheme.authorization_bytes(), 33 + signature_bytes);
    }
    assert_eq!(L1_MAX_AUTHORIZATION_BYTES, 17_121);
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

/// The 128f schemes have no entry in the reference fixture, which predates
/// them. These are the same two cases the fixture's tool makes, recorded from
/// this implementation and reproduced outside it: SLH-BLAKE2s-128f by two
/// Python implementations, one of them written from the source of the
/// network's `ledger_core` alone by this change's reviewer, SLH-DSA-SHA2-128f
/// by OpenSSL 4.1.1 (see the tool's header). The reference itself has not
/// been run on them.
#[test]
fn the_128f_keys_addresses_and_authorizations_are_pinned() {
    let expected = [
        (
            L1Scheme::SlhBlake2s128f,
            [
                (
                    "0a079f61722f6992d40d1777000af86a",
                    "8c2d04d6ca661ea3b1592fdbaabd4bb390a5996dfba0e798fbcb515328efb190",
                    "ea1fb42f839a652cefc49ac37bd566a6fa1a47698dc099c71735ddd0290fc9aa",
                ),
                (
                    "ac2f91dc6801f02a4f9c8160139e90ef",
                    "8f4bda07129fd98861382b57656f9fe6608a9fee2477581f814c8efe9528b7b6",
                    "bd3bbc12d9f49ec28b863aa545ba64fe8b488414acb0ba071df82150be114a68",
                ),
            ],
        ),
        (
            L1Scheme::SlhDsaSha2_128f,
            [
                (
                    "e0162108708242c8bb9e84102021181a",
                    "c141a706b5d014a15f642402766ceb0dc101f9081f8d8b1ae7720d760211f0e0",
                    "04ef442de43c544b7570b7137a3a18d6e0a291f52903f56e22a0c50f84c6bc44",
                ),
                (
                    "0804f5274083573193812f23f993256a",
                    "f5779f3811160b75a29e5ce38369c89ea96ebf0f43efb4cea9b1ec9d49333aa7",
                    "46ceac1c0f829fb0e41c99019ea8b1670e84d593b767418f6288325fb166c500",
                ),
            ],
        ),
    ];
    for (scheme, expected) in expected {
        // The fixture holds each case once per 128s scheme, so every other entry
        // is a new case. A fixture regenerated with more schemes changes this.
        let cases = vectors().into_iter().step_by(2);
        for ((_, vector), (pk_root, address, authorization_sha256)) in cases.zip(expected) {
            let key = scheme.keygen(&bytes(&vector.seed)).unwrap();
            let public_key = key.public_key();
            assert_eq!(hex::encode(&public_key[N..]), pk_root, "{scheme:?}");
            assert_eq!(hex::encode(l1_address(scheme, &public_key)), address);
            let tx_hash = bytes(&vector.tx_hash);
            let authorization = authorize(&key, &tx_hash).unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(&authorization)),
                authorization_sha256,
                "{scheme:?}"
            );
            assert!(l1_verify_tx(&authorization, &tx_hash).unwrap());
        }
    }
}

/// One authorization per scheme serves every check: a 128s signature is the
/// slow part of this module's tests.
#[test]
fn authorizations_verify_and_anything_else_is_refused() {
    let seed = [7u8; 64];
    let tx_hash = [0x5a; L1_TX_HASH_BYTES];
    fn refused(bytes: &[u8], hash: &[u8; L1_TX_HASH_BYTES]) -> bool {
        !l1_verify_tx(bytes, hash).unwrap()
    }
    for scheme in SCHEMES {
        let authorization = l1_authorize_tx_from_seed(&seed, scheme, 0, &tx_hash).unwrap();
        assert_eq!(authorization.len(), scheme.authorization_bytes());
        assert_eq!(authorization[0], scheme.tag());
        let public_key = l1_public_key_from_seed(&seed, scheme, 0).unwrap();
        assert_eq!(authorization[1..33], public_key);
        assert!(l1_verify_tx(&authorization, &tx_hash).unwrap());

        let mut other_hash = tx_hash;
        other_hash[31] ^= 1;
        assert!(refused(&authorization, &other_hash));
        for at in [1, 17, 33, 200, authorization.len() - 1] {
            let mut tampered = authorization.clone();
            tampered[at] ^= 1;
            assert!(refused(&tampered, &tx_hash), "{scheme:?} byte {at}");
        }
        assert!(refused(&authorization[..authorization.len() - 1], &tx_hash));
        assert!(refused(
            &[authorization.clone(), vec![0]].concat(),
            &tx_hash
        ));
        let mut garbage = vec![0xa7; scheme.authorization_bytes()];
        garbage[0] = scheme.tag();
        assert!(refused(&garbage, &tx_hash));
        assert!(refused(&[], &tx_hash));
        assert!(refused(&[scheme.tag()], &tx_hash));

        // Another tag names another scheme, whose check fails, or no scheme:
        // never `Ok(true)`.
        for tag in (0..=u8::MAX).filter(|&tag| tag != scheme.tag()) {
            let mut retagged = authorization.clone();
            retagged[0] = tag;
            assert!(!matches!(l1_verify_tx(&retagged, &tx_hash), Ok(true)));
        }
    }
}

/// "Cannot be checked here" is an error, not `false`: a wallet must not call
/// a valid authorization under a scheme this build does not know invalid.
#[test]
fn an_unknown_tag_is_an_error_not_a_refusal() {
    let tx_hash = [0; L1_TX_HASH_BYTES];
    for length in [1, 40, 7_889, 17_121] {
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
fn keys_differ_by_scheme_and_index() {
    let seed = [2u8; 64];
    let key = |scheme, index| l1_public_key_from_seed(&seed, scheme, index).unwrap();
    let first = key(SCHEME, 0);
    // PK.seed comes from the keygen seed, so it differs too, not only PK.root.
    assert_ne!(first[..N], key(SCHEME, 1)[..N]);
    assert_ne!(first[..N], key(L1Scheme::SlhBlake2s128s, 0)[..N]);
    // The two parameter sets of one hash share no key either.
    let (small, fast) = (L1Scheme::SlhBlake2s128s, L1Scheme::SlhBlake2s128f);
    assert_ne!(key(small, 0)[..N], key(fast, 0)[..N]);
}

#[test]
fn an_address_commits_to_its_scheme() {
    let public_key = [3u8; L1_PUBLIC_KEY_BYTES];
    assert_ne!(
        l1_address(L1Scheme::SlhDsaSha2_128s, &public_key),
        l1_address(L1Scheme::SlhBlake2s128s, &public_key)
    );
}

/// The derivation mapping is a compatibility contract: these keys must not
/// move. Recorded from this implementation for the BIP-39 test mnemonic, and
/// reproduced in full outside it: Python's `hashlib` and `hmac` for the
/// derivation, then OpenSSL 4.1.1 for the SHA-2 key generations and
/// independent Python implementations for the BLAKE2s ones.
#[test]
fn derivation_from_the_test_mnemonic_is_pinned() {
    // Per scheme: account 0, account 1, and account 0 under a passphrase.
    let accounts = [(None, 0), (None, 1), (Some("TREZOR"), 0)];
    let expected = [
        (
            L1Scheme::SlhDsaSha2_128s,
            [
                "137f7e299bdc487b973a52dffab0bcfdc72a14198f5a951faa70e3c8ef340562",
                "d773286dc233a4f81ed4231c63bafa41b1e570c55daed58c9fa96243164a03bb",
                "c8c9e4a980527979f4a0198a4d8f6f83a13334117fc0eabcf0a65a9894c3f973",
            ],
        ),
        (
            L1Scheme::SlhBlake2s128s,
            [
                "b05433ca6a6702ea357011391901d39b561febc7ee49f3bda648d5f4187409ea",
                "5804c4a9e02d02e2223752c734a56ebed4578a8ed2991e7f0bc6b4afadcfd4fe",
                "af5a59f4b7a729d26539187dd84d9127e9c1dac0d86a860b3c9f4481f8610f10",
            ],
        ),
        (
            L1Scheme::SlhBlake2s128f,
            [
                "1856500df39312eb4854627784f2c8a514a08248f6c2703dfe89eeb95f4147cf",
                "3d6866a40c80bc0f1a8f7177cadcdc6bb01e10403ede4bfd7c6f392342e37f9c",
                "3c184b7b42c287b17c27758148dfdb9b2721456561ca35c944a5d19607ef563e",
            ],
        ),
        (
            L1Scheme::SlhDsaSha2_128f,
            [
                "608c016f894809e3af18d58413b7293c0f04c48a687e1bc1046fc5e6485a0e38",
                "1e709eb89ffdc549c33acee53add1e6fa837ce85503c56634f71f5d205c9a548",
                "eb7f57f6a060da9a7814fa5ca9d4b163f01ce389c8cc565a8590fe9593a62e40",
            ],
        ),
    ];
    assert_eq!(expected.len(), SCHEMES.len());
    for (scheme, public_keys) in expected {
        for ((passphrase, index), public_key) in accounts.into_iter().zip(public_keys) {
            let derived = l1_public_key(MNEMONIC, passphrase, scheme, index).unwrap();
            assert_eq!(hex::encode(derived), public_key, "{scheme:?} index {index}");
        }
    }
    assert!(l1_public_key("not a mnemonic", None, SCHEME, 0).is_err());
}
