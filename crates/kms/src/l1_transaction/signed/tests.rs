//! Signed Starknet L1 transaction checks. The authorizations are made by
//! `l1_account` at the two 128f schemes, whose signing is the faster.

use super::super::*;
use crate::l1_account::{l1_authorize_tx_from_seed, L1Scheme};
use sha2::{Digest as _, Sha256};
use std::sync::LazyLock;

const CHAIN_ID: L1ChainId = L1ChainId::DEVNET;
const SHA2: L1Scheme = L1Scheme::SlhDsaSha2_128f;
const BLAKE2S: L1Scheme = L1Scheme::SlhBlake2s128f;

fn body() -> L1TransactionBody {
    L1TransactionBody {
        sender: [0xaa; 32],
        nonce: 7,
        price: 2_000_000_000,
        action: L1Action::Transfers {
            triplet: 1,
            token_id: L1TokenId::Strk,
            transfers: vec![L1Transfer {
                recipient: [1; 32],
                amount: 1000,
            }],
        },
        metadata: Some([0x33; 32]),
    }
}

/// The authorization of `body` on [`CHAIN_ID`] by the key of `seed`.
fn authorization(scheme: L1Scheme, seed: u8, body: &L1TransactionBody) -> Vec<u8> {
    let tx_hash = body.tx_hash(CHAIN_ID).unwrap();
    l1_authorize_tx_from_seed(&[seed; 64], scheme, 0, &tx_hash).unwrap()
}

/// Authorizations of `body()` by the keys of `seeds`, by increasing public
/// key: an authorization starts with its tag and its key.
fn sorted(seeds: &[(L1Scheme, u8)]) -> Vec<Vec<u8>> {
    let mut list: Vec<_> = seeds
        .iter()
        .map(|&(scheme, seed)| authorization(scheme, seed, &body()))
        .collect();
    list.sort();
    list
}

/// Two keys of the sender and two of its guardian, signed once for all the
/// tests.
static SIGNED: LazyLock<L1SignedTransaction> = LazyLock::new(|| L1SignedTransaction {
    body: body(),
    sender: sorted(&[(SHA2, 0x11), (BLAKE2S, 0x12)]),
    guardian: sorted(&[(BLAKE2S, 0x21), (BLAKE2S, 0x22)]),
});

/// [`SIGNED`] after `edit`.
fn edited(edit: impl FnOnce(&mut L1SignedTransaction)) -> L1SignedTransaction {
    let mut transaction = SIGNED.clone();
    edit(&mut transaction);
    transaction
}

/// The bytes of a transaction, whatever rule it breaks.
fn written(transaction: &L1SignedTransaction) -> Vec<u8> {
    let mut out = transaction.body.write();
    for list in [&transaction.sender, &transaction.guardian] {
        out.push(list.len() as u8);
        out.extend(list.iter().flatten());
    }
    out
}

fn decode_error(bytes: &[u8]) -> KmsError {
    L1SignedTransaction::decode(bytes, CHAIN_ID).unwrap_err()
}

#[test]
fn transactions_are_the_body_then_two_lists_and_decode() {
    let kept = [
        (SIGNED.clone(), Some(PIN_BOTH)),
        (edited(|t| t.guardian.clear()), Some(PIN_SENDER)),
        (edited(|t| t.sender.clear()), Some(PIN_GUARDIAN)),
        // Nothing a node checks without state says how many must sign.
        (
            edited(|t| {
                t.sender.clear();
                t.guardian.clear();
            }),
            None,
        ),
        // A key may sign once in each role.
        (edited(|t| t.guardian = t.sender.clone()), None),
        (edited(|t| t.sender.truncate(1)), None),
    ];
    for (transaction, pin) in kept {
        let bytes = transaction.encode(CHAIN_ID).unwrap();
        assert_eq!(bytes, written(&transaction));
        assert!(bytes.starts_with(&transaction.body.encode().unwrap()));
        assert_eq!(
            L1SignedTransaction::decode(&bytes, CHAIN_ID).unwrap(),
            transaction
        );
        if let Some(pin) = pin {
            assert_eq!(hex::encode(Sha256::digest(&bytes)), pin);
        }
    }
    // The tag orders before the key: BLAKE2s-128f is 3, SHA2-128f is 4.
    assert_eq!([SIGNED.sender[0][0], SIGNED.sender[1][0]], [3, 4]);
    let empty = edited(|t| {
        t.sender.clear();
        t.guardian.clear();
    });
    let mut expected = body().encode().unwrap();
    expected.extend_from_slice(&[0, 0]);
    assert_eq!(empty.encode(CHAIN_ID).unwrap(), expected);
}

/// SHA-256 of the encodings of [`SIGNED`], of it with the sender's list
/// alone, and with the guardian's alone. These are Krusty's own encodings
/// under `SNPQ/TX/v0`. The design note records an earlier match with the
/// reference signer, for the previous hash tag.
const PIN_BOTH: &str = "67b12b5218ff2b6b0fafe92c74920751c947040e13779773a08a39aa2b83fe3a";
const PIN_SENDER: &str = "87eed82a10a4dcfc388f7335b59fe5da9f9855b6ebf0ca3f02c956f064bdf2ed";
const PIN_GUARDIAN: &str = "5756dd7a30b3dabfbbf92c9a90d71a24f3974afc8844de17f36c8acfb31f50fb";

/// `count` well-formed entries by increasing key, with made-up keys.
fn many(list: &mut Vec<Vec<u8>>, count: u8) {
    let entry = list[0].clone();
    *list = (0..count)
        .map(|i| {
            let mut entry = entry.clone();
            entry[1] = i;
            entry
        })
        .collect();
}

/// Each rule on the lists, both ways: the transaction does not encode, and
/// its bytes as a node would read them do not decode.
#[test]
fn lists_that_break_a_rule_neither_encode_nor_decode() {
    let twice = |list: &mut Vec<Vec<u8>>| list[1] = list[0].clone();
    let broken = [
        (edited(|t| t.sender.swap(0, 1)), "sender authorizations"),
        (edited(|t| t.guardian.swap(0, 1)), "guardian authorizations"),
        (edited(|t| twice(&mut t.sender)), "sender authorizations"),
        (
            edited(|t| twice(&mut t.guardian)),
            "guardian authorizations",
        ),
        (edited(|t| many(&mut t.sender, 13)), "13 sender"),
        (edited(|t| many(&mut t.guardian, 7)), "7 guardian"),
        (edited(|t| many(&mut t.guardian, 13)), "13 guardian"),
    ];
    for (transaction, why) in broken {
        let error = transaction.encode(CHAIN_ID).unwrap_err();
        assert!(matches!(error, KmsError::SerializationError(_)), "{error}");
        assert!(error.to_string().contains(why), "{error}");
        let error = decode_error(&written(&transaction));
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
    // The order is of the keys, not of the whole entries: the same key with
    // another signature is the same signer, whichever comes first.
    for first in [0, 1] {
        let same_key = edited(|t| {
            t.sender[1] = t.sender[0].clone();
            *t.sender[first].last_mut().unwrap() ^= 1;
        });
        assert_ne!(same_key.sender[0], same_key.sender[1]);
        let error = same_key.encode(CHAIN_ID).unwrap_err();
        assert!(error.to_string().contains("strictly increase"), "{error}");
        let error = decode_error(&written(&same_key));
        assert!(error.to_string().contains("strictly increase"), "{error}");
    }
}

/// What passes the rules on the lists reaches verification: twelve sender
/// entries, six guardian entries, and entries of the 128s schemes, which
/// are shorter. Their signatures are made up, so verification is where they
/// stop.
#[test]
fn lists_at_the_cap_and_of_every_scheme_are_read_and_verified() {
    let of_scheme = |scheme: L1Scheme| {
        let mut entry = vec![0; scheme.authorization_bytes()];
        entry[0] = scheme.tag();
        entry
    };
    let short = [L1Scheme::SlhDsaSha2_128s, L1Scheme::SlhBlake2s128s].map(of_scheme);
    assert!(short[0].len() < SIGNED.sender[0].len());
    let read = [
        edited(|t| many(&mut t.sender, 12)),
        edited(|t| many(&mut t.guardian, 6)),
        // Two together, one ahead of two entries of the longer schemes, and
        // one alone.
        edited(|t| t.guardian = short.to_vec()),
        edited(|t| t.sender.insert(0, short[1].clone())),
        edited(|t| t.sender = vec![short[0].clone()]),
    ];
    for transaction in read {
        let error = transaction.encode(CHAIN_ID).unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
        let error = decode_error(&written(&transaction));
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
    }
}

/// An entry that is not a tag, a key and a signature of the tag's scheme
/// cannot be written so that it reads back.
#[test]
fn authorizations_of_no_scheme_do_not_encode() {
    let misshapen = [
        edited(|t| t.sender[0].clear()),
        edited(|t| t.sender[0].truncate(100)),
        edited(|t| t.guardian[1].push(0)),
        edited(|t| t.guardian[0][0] = 0),
        edited(|t| t.guardian[0][0] = 5),
        // A tag of a scheme of another length.
        edited(|t| t.sender[0][0] = 1),
    ];
    for transaction in misshapen {
        let error = transaction.encode(CHAIN_ID).unwrap_err();
        assert!(matches!(error, KmsError::SerializationError(_)), "{error}");
        assert!(error.to_string().contains("not a known scheme"), "{error}");
    }
}

/// Each position of each list is verified, on encoding and on decoding.
#[test]
fn an_authorization_that_does_not_verify_is_refused() {
    let flip = |entry: &mut Vec<u8>| *entry.last_mut().unwrap() ^= 1;
    let other_body = L1TransactionBody { nonce: 8, ..body() };
    let unverified = [
        edited(|t| flip(&mut t.sender[0])),
        edited(|t| flip(&mut t.sender[1])),
        edited(|t| flip(&mut t.guardian[0])),
        edited(|t| flip(&mut t.guardian[1])),
        // Authorizations of another body.
        edited(|t| t.body = other_body),
        // The other scheme of the same length: the entry keeps its shape and
        // its place in the order, and its signature is of another scheme.
        edited(|t| t.guardian[1][0] = 4),
    ];
    for transaction in unverified {
        let error = transaction.encode(CHAIN_ID).unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
        let error = decode_error(&written(&transaction));
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
    }
    // The hash commits to the chain, so the signatures are of one chain.
    let bytes = SIGNED.encode(CHAIN_ID).unwrap();
    for chain_id in [L1ChainId::TESTNET, L1ChainId::MAINNET] {
        let error = SIGNED.encode(chain_id).unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
        let error = L1SignedTransaction::decode(&bytes, chain_id).unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
    }
}

#[test]
fn malformed_transactions_do_not_decode() {
    let valid = SIGNED.encode(CHAIN_ID).unwrap();
    let body_bytes = body().encode().unwrap().len();
    let entry = SIGNED.sender[0].len();
    // The sender's count, then its first entry's tag.
    let (count, tag) = (body_bytes, body_bytes + 1);
    // The guardian's count follows the sender's two entries.
    let guardian_count = count + 1 + 2 * entry;
    let with_byte = |at: usize, byte: u8| {
        let mut bytes = valid.clone();
        bytes[at] = byte;
        bytes
    };
    let mut trailing = valid.clone();
    trailing.push(0);
    let broken_body = edited(|t| {
        t.body.action = L1Action::Transfers {
            triplet: 6,
            token_id: L1TokenId::Strk,
            transfers: Vec::new(),
        }
    });
    let malformed = [
        (valid[..valid.len() - 1].to_vec(), "end early"),
        (valid[..body_bytes].to_vec(), "end early"),
        (valid[..=count].to_vec(), "end early"),
        (valid[..guardian_count].to_vec(), "end early"),
        (trailing, "bytes after the transaction"),
        (with_byte(count, 13), "13 sender authorizations"),
        (with_byte(guardian_count, 13), "13 guardian authorizations"),
        // A count above what follows, and one below it.
        (with_byte(guardian_count, 3), "end early"),
        (with_byte(guardian_count, 1), "bytes after the transaction"),
        (with_byte(tag, 0), "scheme tag 0"),
        (with_byte(tag, 5), "scheme tag 5"),
        (with_byte(guardian_count + 1, 9), "scheme tag 9"),
        (with_byte(0, 2), "version 2"),
        (written(&broken_body), "triplet 6"),
    ];
    for (bytes, why) in malformed {
        let error = decode_error(&bytes);
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{why}: {error}");
    }
    // Prefixes are refused without a panic: every one up to the first key,
    // those around the start of each later entry, and a sample of the rest.
    let starts = [
        count + 1 + entry,
        guardian_count,
        guardian_count + 1 + entry,
    ];
    let cuts = (0..tag + 34)
        .chain(starts.iter().flat_map(|&at| at - 2..at + 35))
        .chain((0..valid.len()).step_by(valid.len() / 97));
    for cut in cuts {
        let error = decode_error(&valid[..cut]);
        assert!(error.to_string().contains("end early"), "{cut}: {error}");
    }
}
