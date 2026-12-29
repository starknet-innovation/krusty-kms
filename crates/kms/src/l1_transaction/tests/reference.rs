//! The reference's own published vectors, copied as they are (see
//! `tests/fixtures/README.md`): bodies with their encodings and hashes,
//! signed transactions with the key generation seeds of their signers, and
//! bytes a node refuses.

use super::*;
use crate::l1_account::{l1_address, tests::authorize_from_keygen_seed};
use serde_json::Value;

const BODIES: &str = include_str!("../../../tests/fixtures/l1_reference_transaction_vectors.json");
const SIGNED: &str =
    include_str!("../../../tests/fixtures/l1_reference_signed_transaction_vectors.json");

fn vectors(document: &str, field: &str, count: usize) -> Vec<Value> {
    let document: Value = serde_json::from_str(document).unwrap();
    let vectors = document[field].as_array().unwrap().clone();
    assert_eq!(vectors.len(), count, "{field}");
    vectors
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
}

fn array<const L: usize>(value: &Value) -> [u8; L] {
    bytes(value).try_into().unwrap()
}

fn parsed<T: core::str::FromStr<Err: core::fmt::Debug>>(value: &Value) -> T {
    value.as_str().unwrap().parse().unwrap()
}

fn small(value: &Value) -> u8 {
    value.as_u64().unwrap().try_into().unwrap()
}

/// `None` for a `null`; a field that is absent is an error.
fn optional<T>(value: &Value, read: impl FnOnce(&Value) -> T) -> Option<T> {
    (!value.is_null()).then(|| read(value))
}

fn list<T>(value: &Value, read: impl FnMut(&Value) -> T) -> Vec<T> {
    value.as_array().unwrap().iter().map(read).collect()
}

fn scheme(name: &Value) -> L1Scheme {
    match name.as_str().unwrap() {
        "slh_dsa_sha2_128s" => L1Scheme::SlhDsaSha2_128s,
        "slh_blake2s_128s" => L1Scheme::SlhBlake2s128s,
        "slh_blake2s_128f" => L1Scheme::SlhBlake2s128f,
        "slh_dsa_sha2_128f" => L1Scheme::SlhDsaSha2_128f,
        other => panic!("scheme {other}"),
    }
}

fn delay(seconds: &Value) -> L1Delay {
    let seconds = seconds.as_u64().unwrap();
    let mut delays = L1Delay::ALL.into_iter();
    delays.find(|delay| delay.seconds() == seconds).unwrap()
}

fn logical_key(slots: &Value) -> L1LogicalKey {
    let slots = list(slots, |slot| L1PublicKey {
        scheme: scheme(&slot["scheme"]),
        bytes: array(&slot["public_key"]),
    });
    match slots[..] {
        [first] => key(first, None),
        [first, second] => key(first, Some(second)),
        _ => panic!("a key of {} slots", slots.len()),
    }
}

fn triplet(row: &Value) -> L1Triplet {
    L1Triplet {
        guardian_required: row["guardian_required"].as_bool().unwrap(),
        owner_threshold: small(&row["owner_threshold"]),
        delay: delay(&row["delay_seconds"]),
    }
}

fn policy(policy: &Value) -> L1AccountPolicy {
    L1AccountPolicy {
        keys: list(&policy["keys"], logical_key),
        transfer_triplets: list(&policy["transfer_triplets"], triplet),
        change_config_triplets: list(&policy["change_policy_triplets"], triplet),
        guardian: optional(&policy["guardian"], array),
        watchers: list(&policy["watchers"], array),
        threshold_as_guardian: optional(&policy["threshold_as_guardian"], small),
        threshold_as_watcher: optional(&policy["threshold_as_watcher"], small),
        delayed_fee_cap: parsed(&policy["delayed_fee_cap"]),
    }
}

fn action(action: &Value) -> L1Action {
    if let Some(transfer) = action.get("transfer") {
        L1Action::Transfers {
            triplet: small(&transfer["triplet_index"]),
            token_id: L1TokenId::from_number(small(&transfer["token_id"]).into()).unwrap(),
            transfers: list(&transfer["transfers"], |transfer| L1Transfer {
                recipient: array(&transfer["recipient"]),
                amount: parsed(&transfer["amount"]),
            }),
        }
    } else if let Some(change) = action.get("change_policy") {
        L1Action::ChangePolicy {
            triplet: small(&change["triplet_index"]),
            policy: policy(&change["policy"]),
        }
    } else {
        L1Action::Alert(delay(&action["alert_seconds"]))
    }
}

fn reference_body(body: &Value) -> L1TransactionBody {
    assert_eq!(small(&body["version"]), VERSION);
    L1TransactionBody {
        sender: array(&body["sender"]),
        nonce: parsed(&body["nonce"]),
        price: parsed(&body["price"]),
        action: action(&body["action"]),
        metadata: optional(&body["metadata"], array),
    }
}

#[test]
fn bodies_encode_hash_and_decode_as_the_reference_says() {
    let mut longest = 0;
    for vector in vectors(BODIES, "vectors", 12) {
        let name = &vector["name"];
        let body = reference_body(&vector["body"]);
        let encoding = bytes(&vector["body_encoding"]);
        assert_eq!(body.encode().unwrap(), encoding, "{name}");
        assert_eq!(L1TransactionBody::decode(&encoding).unwrap(), body);
        let tx_hash = body.tx_hash(parsed(&vector["chain_id"])).unwrap();
        assert_eq!(tx_hash, array(&vector["tx_hash"]), "{name}");
        longest = longest.max(encoding.len());
    }
    // The longest body the format has, a whole policy with metadata.
    assert_eq!(longest, 1183);
}

#[test]
fn bodies_the_reference_refuses_do_not_decode() {
    for vector in vectors(BODIES, "undecodable", 51) {
        let decoded = L1TransactionBody::decode(&bytes(&vector["encoding"]));
        let refused = matches!(decoded, Err(KmsError::DeserializationError(_)));
        assert!(refused, "{}: {decoded:?}", vector["why"]);
    }
}

/// Krusty signs each body with the reference's keys, by their key generation
/// seeds, and gives the reference's bytes.
#[test]
fn signed_transactions_are_the_references_byte_for_byte() {
    for vector in vectors(SIGNED, "vectors", 4) {
        let name = &vector["name"];
        let chain_id: L1ChainId = parsed(&vector["chain_id"]);
        let body = reference_body(&vector["body"]);
        let tx_hash = body.tx_hash(chain_id).unwrap();
        assert_eq!(tx_hash, array(&vector["tx_hash"]), "{name}");
        let sign = |signer: &Value| {
            let scheme = scheme(&signer["scheme"]);
            let public_key = array(&signer["public_key"]);
            assert_eq!(l1_address(scheme, &public_key), array(&signer["address"]));
            let seed = array(&signer["seed"]);
            let authorization = authorize_from_keygen_seed(&seed, scheme, &tx_hash);
            assert_eq!(authorization[1..33], public_key, "{name}");
            authorization
        };
        let transaction = L1SignedTransaction {
            body,
            sender: list(&vector["sender_signers"], sign),
            guardian: list(&vector["guardian_signers"], sign),
        };
        let encoding = bytes(&vector["encoding"]);
        assert_eq!(transaction.encode(chain_id).unwrap(), encoding, "{name}");
        assert_eq!(
            L1SignedTransaction::decode(&encoding, chain_id).unwrap(),
            transaction,
            "{name}"
        );
    }
}

#[test]
fn signed_transactions_the_reference_refuses_do_not_decode() {
    for vector in vectors(SIGNED, "undecodable", 10) {
        let decoded = L1SignedTransaction::decode(&bytes(&vector["encoding"]), L1ChainId::DEVNET);
        let refused = matches!(decoded, Err(KmsError::DeserializationError(_)));
        assert!(refused, "{}: {decoded:?}", vector["why"]);
    }
}
