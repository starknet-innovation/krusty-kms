//! Starknet L1 signer checks. `tests/fixtures/l1_account_vectors.json` is the
//! output of `tools/l1-account-vectors.rs`, run in the network's `ledger_core`
//! crate: two cases, each under every scheme of the reference. An
//! authorization is compared through its SHA-256.

use super::*;
use crate::zeroizing_hmac::slip21_key;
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

/// The fixture's cases: two under each scheme.
fn vectors() -> Vec<(L1Scheme, Vector)> {
    let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors.len(), 8);
    let vectors: Vec<_> = vectors
        .into_iter()
        .map(|vector| (L1Scheme::from_tag(vector.tag).unwrap(), vector))
        .collect();
    // Two cases under each scheme, so none is left unchecked.
    for scheme in SCHEMES {
        let cases = vectors.iter().filter(|(of, _)| *of == scheme).count();
        assert_eq!(cases, 2, "{scheme:?}");
    }
    vectors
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

/// A scheme's name is in its key derivation label, so it must not move.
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
        "c0313cf55a3eb0a953dcf896ddfd56cacf1fcba0ec7716cf1609810049639afc"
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
    // No two schemes share either half of a key: the two parameter sets of
    // one hash are as apart as two hashes are.
    for (i, one) in SCHEMES.into_iter().enumerate() {
        for other in &SCHEMES[i + 1..] {
            let (one_key, other_key) = (key(one, 0), key(*other, 0));
            assert_ne!(one_key[..N], other_key[..N], "{one:?} {other:?}");
            assert_ne!(one_key[N..], other_key[N..], "{one:?} {other:?}");
        }
    }
}

#[test]
fn an_address_commits_to_its_scheme() {
    let public_key = [3u8; L1_PUBLIC_KEY_BYTES];
    let addresses = SCHEMES.map(|scheme| l1_address(scheme, &public_key));
    for (i, address) in addresses.iter().enumerate() {
        assert!(!addresses[i + 1..].contains(address), "{:?}", SCHEMES[i]);
    }
}

/// An account's label, byte for byte: the prefix, the scheme name, a slash,
/// then the index in decimal with no leading zero, and nothing before or
/// after. Every byte is printable ASCII, so none is the zero that would end
/// a label taken as text.
#[test]
fn an_account_label_is_the_prefix_the_scheme_a_slash_and_the_decimal_index() {
    let label = |scheme, index| String::from_utf8(account_label(scheme, index)).unwrap();
    assert_eq!(
        label(L1Scheme::SlhDsaSha2_128s, 0),
        "Starknet L1 account/SLH-DSA-SHA2-128s/0"
    );
    assert_eq!(
        label(L1Scheme::SlhDsaSha2_128f, 1),
        "Starknet L1 account/SLH-DSA-SHA2-128f/1"
    );
    assert_eq!(
        label(L1Scheme::SlhBlake2s128f, 10),
        "Starknet L1 account/SLH-BLAKE2s-128f/10"
    );
    // 0x0102_0304: the digits are the number's, not its bytes'.
    assert_eq!(
        label(L1Scheme::SlhBlake2s128f, 0x0102_0304),
        "Starknet L1 account/SLH-BLAKE2s-128f/16909060"
    );
    assert_eq!(
        label(L1Scheme::SlhBlake2s128s, MAX_ACCOUNT_INDEX),
        "Starknet L1 account/SLH-BLAKE2s-128s/2147483647"
    );
    for scheme in SCHEMES {
        for index in [0, 9, 10, 255, 256, 1 << 24, MAX_ACCOUNT_INDEX] {
            let unprintable = account_label(scheme, index)
                .into_iter()
                .filter(|byte| !(0x20..=0x7e).contains(byte))
                .count();
            assert_eq!(unprintable, 0, "{scheme:?} index {index}");
        }
    }
    // The slash after a scheme name ends it only if no name holds one.
    let with_a_slash = SCHEMES
        .map(L1Scheme::name)
        .iter()
        .filter(|name| name.contains('/'))
        .count();
    assert_eq!(with_a_slash, 0);
}

/// The account's node is a child of the master node at one label. The index
/// as 4 bytes in place of its digits, or the same three parts as three
/// labels, are other nodes, with other keys.
#[test]
fn an_account_node_is_one_label_under_the_master_node() {
    let seed = mnemonic_to_seed(MNEMONIC, "").unwrap();
    let key = |labels: &[&[u8]]| hex::encode(slip21_key(&seed, labels).unwrap());
    assert_eq!(
        account_label(SCHEME, 1),
        b"Starknet L1 account/SLH-DSA-SHA2-128s/1"
    );
    assert_eq!(
        key(&[&account_label(SCHEME, 1)]),
        "6cc316a3ed1c5e64fdbf919fe78dad8a5a3388cadfcde1b41bf97ca1275e7827"
    );
    assert_eq!(
        key(&[b"Starknet L1 account/SLH-DSA-SHA2-128s/\x00\x00\x00\x01"]),
        "0cad8536403262eae9dc1d1f246c58e0a4e8961de321fd66423b2b1d6c8c544a"
    );
    assert_eq!(
        key(&[b"Starknet L1 account", b"SLH-DSA-SHA2-128s", &[0, 0, 0, 1]]),
        "fc794d23099558701cb88e4034e35e672d6d05f2e752402ff7f3d0ae91ce5583"
    );
}

/// The derivation mapping is a compatibility contract: these keys must not
/// move. Recorded from this implementation for the BIP-39 test mnemonic, and
/// reproduced in full outside it: Python's `hashlib` and `hmac` for the
/// derivation, then OpenSSL 4.1.1 for the SHA-2 key generations and, for all
/// four schemes, the network's reference implementation with its own
/// derivation moved to one label the same way (on its commit `95a213b`, which
/// has the four schemes and was not in its public repository then).
#[test]
fn derivation_from_the_test_mnemonic_is_pinned() {
    // Per scheme: account 0, account 1, and account 0 under a passphrase.
    let accounts = [(None, 0), (None, 1), (Some("TREZOR"), 0)];
    let expected = [
        (
            L1Scheme::SlhDsaSha2_128s,
            [
                "a0d26247c5390f181276bcefb18db3f90dbe842b834e8b2e1c790611a1cab257",
                "e9bf64cf8beb1fa1d63835571fa602672c8f642d65ea3c31e6b66fd39150d4c6",
                "679b38178e37a144185ee31e4ddd6fef71ca44c4dbf2eb7b709699435613f726",
            ],
        ),
        (
            L1Scheme::SlhBlake2s128s,
            [
                "2fd8bfd4f2b161690c215b3bec29c99e851cfbdb54ce212cd3759acb8726edeb",
                "d008f1ac66213870b952587110689fb9488d464ef37355f14813bd3346969e91",
                "332cc10a484b7926276d11c2aba6180140dc717aa47adfc2d6fd1016d85493c6",
            ],
        ),
        (
            L1Scheme::SlhBlake2s128f,
            [
                "b73d437bbd6041f0a6574c602fc347bfebc7d3d0e8df655647f93fd099261a4c",
                "c962eb2a3c26765468bddc750267c8cd24b24e0f0ec057fbb2e9994d722f2233",
                "ea1bb16cb89e7ac861e7524b7633387813db9d91951af6e77b07fffef181f6d8",
            ],
        ),
        (
            L1Scheme::SlhDsaSha2_128f,
            [
                "dd7c2522801a3ececfeef102cd06ad8c00746819f6781160d7433ac2049ca2ab",
                "5bad75bfe12bc709aeaa44b7594b5dfde6977fa0c0fb98ad8b4fbb35a58cd6fd",
                "4d36afc40ebc6dcf68daade5e651d844bd29cb7f25f7f361c973e7311ef70bdc",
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
