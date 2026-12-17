//! Starknet L1 key derivation checks: the SLIP-0021 label of an account, the
//! node it names, and the keys the BIP-39 test mnemonic gives.

use super::*;
use crate::zeroizing_hmac::slip21_key;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SCHEMES: [L1Scheme; 4] = L1Scheme::ALL;
/// The scheme of the checks that do not depend on one: its hash is the faster.
const SCHEME: L1Scheme = L1Scheme::SlhDsaSha2_128s;

/// An account's label, byte for byte: the prefix, the scheme name, a colon,
/// then the index in decimal with no leading zero, and nothing before or
/// after. Every byte is printable ASCII, so none is the zero that would end
/// a label taken as text.
#[test]
fn an_account_label_is_the_prefix_the_scheme_a_colon_and_the_decimal_index() {
    let label = |scheme, index| String::from_utf8(account_label(scheme, index)).unwrap();
    assert_eq!(
        label(L1Scheme::SlhDsaSha2_128s, 0),
        "Starknet L1 account:SLH-DSA-SHA2-128s:0"
    );
    assert_eq!(
        label(L1Scheme::SlhDsaSha2_128f, 1),
        "Starknet L1 account:SLH-DSA-SHA2-128f:1"
    );
    assert_eq!(
        label(L1Scheme::SlhBlake2s128f, 10),
        "Starknet L1 account:SLH-BLAKE2s-128f:10"
    );
    // 0x0102_0304: the digits are the number's, not its bytes'.
    assert_eq!(
        label(L1Scheme::SlhBlake2s128f, 0x0102_0304),
        "Starknet L1 account:SLH-BLAKE2s-128f:16909060"
    );
    assert_eq!(
        label(L1Scheme::SlhBlake2s128s, MAX_ACCOUNT_INDEX),
        "Starknet L1 account:SLH-BLAKE2s-128s:2147483647"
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
    // The colon after a scheme name ends it only if no name holds one. Nor
    // does a name hold the slash SLIP-0021 writes between the labels of a
    // path, so a label never reads as a path of several.
    let with_a_separator = SCHEMES
        .map(L1Scheme::name)
        .iter()
        .filter(|name| name.contains([':', '/']))
        .count();
    assert_eq!(with_a_separator, 0);
}

/// The account's node is a child of the master node at one label. Slashes in
/// place of the colons, the index as 4 bytes in place of its digits, or the
/// same three parts as three labels, are other nodes, with other keys.
#[test]
fn an_account_node_is_one_label_under_the_master_node() {
    let seed = mnemonic_to_seed(MNEMONIC, "").unwrap();
    let key = |labels: &[&[u8]]| hex::encode(slip21_key(&seed, labels).unwrap());
    assert_eq!(
        account_label(SCHEME, 1),
        b"Starknet L1 account:SLH-DSA-SHA2-128s:1"
    );
    assert_eq!(
        key(&[&account_label(SCHEME, 1)]),
        "76372de3bf317ab6113600eef81c352cff3e920ec86b3009ca700c1946ec7f12"
    );
    assert_eq!(
        key(&[b"Starknet L1 account/SLH-DSA-SHA2-128s/1"]),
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
/// derivation moved to the same label (on its commit `ca09052`, which was not
/// in its public repository then).
#[test]
fn derivation_from_the_test_mnemonic_is_pinned() {
    // Per scheme: account 0, account 1, and account 0 under a passphrase.
    let accounts = [(None, 0), (None, 1), (Some("TREZOR"), 0)];
    let expected = [
        (
            L1Scheme::SlhDsaSha2_128s,
            [
                "5f77d9d5d013102856bb7131da77badd4b9f20ce431cd7a24d511a8ce2d50992",
                "45b39b37d45fa3224464ba07a5687e1a32bdf855f68a810178323d15056936e6",
                "16d1c67ac121843b54598fb31e792e9b1ff875edf074bf350bcc74929574f8a1",
            ],
        ),
        (
            L1Scheme::SlhBlake2s128s,
            [
                "357e031ee63d3ca3e2fbf60a807888322da284441920e6dd26925223d8d01066",
                "1a3b0cbabee04a3c44699b753582e82e453029449b8d0a62dd5c0f19441bfdb3",
                "bb4af100e9b2fcc208e6700bfbea48cb2e6605aa2f95681749a6ee8b708146fd",
            ],
        ),
        (
            L1Scheme::SlhBlake2s128f,
            [
                "fc0a2a12c3e4c34c59204b71457712ea8bf100cc34f7f268220a8ac5d5be4601",
                "2e0fd44e977ac9c842538370e3f546957bc418d8c0f8ce6a28e46f0828cfeb0b",
                "3b69012d0be988a5ee4dc91840025986e97adad35541fe2c03456c180bf3b27f",
            ],
        ),
        (
            L1Scheme::SlhDsaSha2_128f,
            [
                "c1c26bb696519cfb30e1556c1a7012629455ebd4fa24a16e41d689443c65bcb8",
                "fdbb57ded0f722217376c845953cf48aa9c0b62d04bb79675840f94a73bdff64",
                "198964955e5b6599cc761ec01ac68b7d8d4a89bfb30a0e688259529051d365f4",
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
