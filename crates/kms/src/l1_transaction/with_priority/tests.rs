//! The deprecated types do what they did in Krusty 4.3.0. The digests here
//! are the ones that release's own tests and fixture held it to.

use super::super::tests::{address, cases};
use super::super::{L1SignedTransaction, L1TransactionBody, L1Transfer};
use super::*;
use crate::l1_account::{l1_authorize_tx_from_seed, L1Scheme};
use krusty_kms_common::KmsError;
use sha2::{Digest as _, Sha256};

/// Bytes before the priority: the version, the sender, the nonce, the price.
const PRIORITY_AT: usize = 57;

/// The `tx_hash` of each vector of 4.3.0's `l1_transaction_vectors.json`,
/// which `tools/l1-transaction-vectors.py` wrote.
const HASHES: [(&str, &str); 13] = [
    (
        "one_transfer",
        "a23eba4eda50b6c063cfe7a0d0e2512bcabe57f5593e6f0d4e8df923e2b43af1",
    ),
    (
        "sixteen_transfers",
        "eb247900177e4b44c8d652e2c4922f8c7e3183e3efc2093830524bb309f32937",
    ),
    (
        "single_key_policy",
        "2cfa881f4bcd51be9752da12a66f5d1206084dd81e6e509638f591b2ed5a4ca2",
    ),
    (
        "full_policy",
        "fb354abb1b711024135c3198acf3f09a9362a670394eb0ef52bfc5a8bd377fce",
    ),
    (
        "mixed_scheme_policy",
        "63b0471c56a758fddcc3d0253f90a63b05aa29118ef5a2d661ce9de9ca0d60a5",
    ),
    (
        "guardian_only_policy",
        "e0c7dc9eb6e5edc1e7ccd722b7bd546d3fcd4fafa5509db5cba661fd42feaf12",
    ),
    (
        "alert_two_weeks",
        "2963612fcbda935513eeff5a72a0b3480d67ba6c2d12450947e7a2907b4a070a",
    ),
    (
        "alert_two_hours",
        "bf030bda909da1290d3a65851a9556ffafe6112dd63e93f76c511f1f6f4e2d2f",
    ),
    (
        "alert_clear",
        "0af33f16f04d6c032789236df3ebde791de76ad864390266d0f8e93a7cfd0572",
    ),
    (
        "transfer_metadata",
        "6cf492fee9ca2f04e9deef4f28aa4fd247bacd84c0a28186d28565e49dc27533",
    ),
    (
        "transfer_metadata_zeros",
        "21575e91df21c9ddc122200299f9c5844b5c485443df2aac3cda115da3853c0b",
    ),
    (
        "alert_metadata",
        "c86e85f0e178e4c27f53a64ce8943ca5b070ce46776104328b1c1d5c1df2f70e",
    ),
    (
        "full_policy_metadata",
        "1c3adf1ed031cd726973d4d720936e8c498ba5466ac15dbdb4d47e24bc9552e3",
    ),
];

fn with_priority(body: L1TransactionBody, priority: u128) -> L1ActionBody {
    L1ActionBody {
        sender: body.sender,
        nonce: body.nonce,
        price: body.price,
        priority,
        action: body.action,
        metadata: body.metadata,
    }
}

fn transfer(triplet: u8) -> L1ActionBody {
    L1ActionBody {
        sender: address(0x11),
        nonce: 7,
        price: 5,
        priority: 3,
        action: L1Action::Transfers {
            triplet,
            transfers: vec![L1Transfer {
                recipient: address(0x33),
                amount: 1000,
            }],
        },
        metadata: None,
    }
}

#[test]
fn bodies_encode_hash_and_decode_as_in_4_3_0() {
    let cases = cases();
    assert_eq!(cases.len(), HASHES.len());
    for (name, body) in cases {
        let (priority, network) = match name {
            "sixteen_transfers" => (u128::MAX, u64::MAX),
            _ => (1_000_000_000, 1),
        };
        let mut expected = body.encode().unwrap();
        expected.splice(PRIORITY_AT..PRIORITY_AT, priority.to_le_bytes());
        let body = with_priority(body, priority);
        assert_eq!(body.encode().unwrap(), expected, "{name}");
        assert_eq!(L1ActionBody::decode(&expected).unwrap(), body, "{name}");
        let (_, hash) = HASHES.iter().find(|(of, _)| *of == name).unwrap();
        assert_eq!(hex::encode(body.tx_hash(network).unwrap()), *hash, "{name}");
    }
    // The hashes the network's reference pinned while it had the field.
    for (triplet, hash) in [
        (
            2,
            "4f3034876fb7944f10bc2b08507fa1f58f015bcc3b0bb5c09037d9bcbf83b258",
        ),
        (
            1,
            "cca73e2c02eaa807f4f5cef093c9565f8694cb38a2e40b033fe27163762b3d07",
        ),
    ] {
        assert_eq!(hex::encode(transfer(triplet).tx_hash(42).unwrap()), hash);
    }
}

#[test]
fn a_priority_above_the_price_is_the_first_rule() {
    let at_the_price = L1ActionBody {
        priority: 5,
        ..transfer(0)
    };
    assert!(at_the_price.check().is_ok());
    // A triplet out of range as well: the priority is named first.
    for triplet in [0, 6] {
        let body = L1ActionBody {
            priority: 6,
            ..transfer(triplet)
        };
        for error in [body.check().unwrap_err(), body.encode().unwrap_err()] {
            assert!(matches!(error, KmsError::SerializationError(_)), "{error}");
            assert!(error.to_string().contains("priority above"), "{error}");
        }
        assert!(body.tx_hash(1).is_err());
    }
    let error = transfer(6).check().unwrap_err();
    assert!(error.to_string().contains("triplet 6"), "{error}");
}

#[test]
fn malformed_bodies_do_not_decode() {
    let valid = transfer(0).encode().unwrap();
    let with_byte = |at: usize, byte: u8| {
        let mut bytes = valid.clone();
        bytes[at] = byte;
        bytes
    };
    let mut trailing = valid.clone();
    trailing.push(0);
    for (bytes, why) in [
        (with_byte(0, 2), "version 2"),
        (with_byte(PRIORITY_AT, 6), "priority above"),
        (with_byte(PRIORITY_AT + 16, 3), "action byte 3"),
        (with_byte(PRIORITY_AT + 17, 6), "triplet 6"),
        (trailing, "bytes after the body"),
    ] {
        let error = L1ActionBody::decode(&bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
    for end in 0..valid.len() {
        assert!(L1ActionBody::decode(&valid[..end]).is_err(), "{end}");
    }
}

/// Why the documentation says not to sign the old hash: these bytes are a
/// body in both formats, with one hash, and pay different accounts.
#[test]
fn one_encoding_can_be_a_body_in_both_formats() {
    let mut priority = [0x01; 16];
    // Read as the action, the triplet and a count of two transfers.
    priority[..3].copy_from_slice(&[0, 0, 2]);
    let mut metadata = [0x44; 32];
    // Read as the byte that says there is no metadata.
    metadata[31] = 0;
    let old = L1ActionBody {
        price: u128::MAX,
        priority: u128::from_le_bytes(priority),
        action: L1Action::Transfers {
            triplet: 0,
            transfers: vec![L1Transfer {
                recipient: address(0x33),
                amount: u128::from_le_bytes([0x02; 16]),
            }],
        },
        metadata: Some(metadata),
        ..transfer(0)
    };
    let new = L1TransactionBody::decode(&old.encode().unwrap()).unwrap();
    assert_eq!(new.tx_hash(1).unwrap(), old.tx_hash(1).unwrap());
    assert_ne!(new.action, old.action);
}

/// The digests 4.3.0 pinned for a transaction signed by two keys of the
/// sender and two of its guardian, and for each list alone.
#[test]
fn transactions_encode_and_decode_as_in_4_3_0() {
    const NETWORK: u64 = 42;
    let body = L1ActionBody {
        sender: address(0xaa),
        price: 2_000_000_000,
        priority: 1_000_000_000,
        action: L1Action::Transfers {
            triplet: 1,
            transfers: vec![L1Transfer {
                recipient: address(1),
                amount: 1000,
            }],
        },
        metadata: Some([0x33; 32]),
        ..transfer(0)
    };
    let tx_hash = body.tx_hash(NETWORK).unwrap();
    let sorted = |keys: [(L1Scheme, u8); 2]| {
        let mut list = keys.map(|(scheme, seed)| {
            l1_authorize_tx_from_seed(&[seed; 64], scheme, 0, &tx_hash).unwrap()
        });
        list.sort();
        list.to_vec()
    };
    let (sha2, blake2s) = (L1Scheme::SlhDsaSha2_128f, L1Scheme::SlhBlake2s128f);
    let both = L1Transaction {
        body,
        sender: sorted([(sha2, 0x11), (blake2s, 0x12)]),
        guardian: sorted([(blake2s, 0x21), (blake2s, 0x22)]),
    };
    let sender_only = L1Transaction {
        guardian: Vec::new(),
        ..both.clone()
    };
    let guardian_only = L1Transaction {
        sender: Vec::new(),
        ..both.clone()
    };
    for (transaction, digest) in [
        (
            &both,
            "5111a1503fa5dd71010ff53aae8426277611e50d57075434270e5fb14456e14a",
        ),
        (
            &sender_only,
            "4ad184bbe262564ba5e4b0ba76ec3da59191a43d1c14d7537d248d3be973acdc",
        ),
        (
            &guardian_only,
            "e0a57f1e04ee45dca5a23a428ab28eda73d28476effe0d146b4724fbd3411860",
        ),
    ] {
        let bytes = transaction.encode(NETWORK).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&bytes)), digest);
        assert_eq!(
            &L1Transaction::decode(&bytes, NETWORK).unwrap(),
            transaction
        );
        assert!(L1SignedTransaction::decode(&bytes, NETWORK).is_err());
        for error in [
            transaction.encode(NETWORK + 1).unwrap_err(),
            L1Transaction::decode(&bytes, NETWORK + 1).unwrap_err(),
        ] {
            assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
        }
    }
    refusals_of_transactions(&both, NETWORK);
}

/// A rule of the lists, on both sides, and which rule is named first.
fn refusals_of_transactions(valid: &L1Transaction, network: u64) {
    let bytes = valid.encode(network).unwrap();
    let body_bytes = valid.body.encode().unwrap().len();
    let entry = valid.sender[0].len();
    let mut unordered = valid.clone();
    unordered.sender.swap(0, 1);
    let mut unordered_bytes = bytes.clone();
    unordered_bytes[body_bytes + 1..][..2 * entry].rotate_left(entry);
    // A broken body is named before the broken list that follows it.
    let mut broken_body = unordered.clone();
    broken_body.body.priority = broken_body.body.price + 1;
    let mut broken_body_bytes = unordered_bytes.clone();
    broken_body_bytes[PRIORITY_AT + 15] = 1;
    let mut trailing = bytes.clone();
    trailing.push(0);

    for (transaction, why) in [
        (unordered, "strictly increase"),
        (broken_body, "priority above"),
    ] {
        let error = transaction.encode(network).unwrap_err();
        assert!(matches!(error, KmsError::SerializationError(_)), "{error}");
        assert!(error.to_string().contains(why), "{error}");
    }
    for (bytes, why) in [
        (unordered_bytes, "strictly increase"),
        (broken_body_bytes, "priority above"),
        (trailing, "bytes after the transaction"),
        (bytes[..bytes.len() - 1].to_vec(), "end early"),
    ] {
        let error = L1Transaction::decode(&bytes, network).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}
