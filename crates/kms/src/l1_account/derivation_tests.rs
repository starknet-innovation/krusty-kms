//! Starknet L1 key derivation checks: the SLIP-0021 label of an account, the
//! node it names, and the keys the BIP-39 test mnemonic gives.

use super::*;
use crate::zeroizing_hmac::slip21_key;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SCHEMES: [L1Scheme; 4] = L1Scheme::ALL;
/// The scheme of the checks that do not depend on one: its hash is the faster.
const SCHEME: L1Scheme = L1Scheme::SlhDsaSha2_128s;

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
