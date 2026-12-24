//! The primary type of a typed-data document must name a struct that `types`
//! declares (or the domain type). starknet.js hashes the message as a struct
//! and refuses any other primary type.

use krusty_kms::{compute_typed_data_message_hash, encode_typed_data_value};
use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

const ACCOUNT: Felt = Felt::from_hex_unchecked("0x1234");

fn hash(document: &Value) -> krusty_kms_common::Result<Felt> {
    compute_typed_data_message_hash(&document.to_string(), &ACCOUNT)
}

/// A document of each revision whose types declare a struct `Msg`, a struct
/// `Pair` and, in revision 1, an enum `Choice`.
fn document(revision: u8, primary_type: &str, message: Value) -> Value {
    if revision == 0 {
        json!({
            "types": {
                "StarkNetDomain": [
                    {"name": "name", "type": "felt"},
                    {"name": "version", "type": "felt"},
                    {"name": "chainId", "type": "felt"}
                ],
                "Msg": [{"name": "a", "type": "felt"}, {"name": "p", "type": "Pair"}],
                "Pair": [{"name": "low", "type": "felt"}, {"name": "high", "type": "felt"}]
            },
            "primaryType": primary_type,
            "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN"},
            "message": message
        })
    } else {
        json!({
            "types": {
                "StarknetDomain": [
                    {"name": "name", "type": "shortstring"},
                    {"name": "version", "type": "shortstring"},
                    {"name": "chainId", "type": "shortstring"},
                    {"name": "revision", "type": "shortstring"}
                ],
                "Msg": [
                    {"name": "a", "type": "felt"},
                    {"name": "p", "type": "Pair"},
                    {"name": "choice", "type": "enum", "contains": "Choice"}
                ],
                "Pair": [{"name": "low", "type": "felt"}, {"name": "high", "type": "felt"}],
                "Choice": [{"name": "Yes", "type": "()"}, {"name": "No", "type": "(felt)"}]
            },
            "primaryType": primary_type,
            "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
            "message": message
        })
    }
}

fn pair() -> Value {
    json!({"low": "0x1", "high": "0x2"})
}

fn msg(revision: u8) -> Value {
    if revision == 0 {
        json!({"a": "0x1", "p": pair()})
    } else {
        json!({"a": "0x1", "p": pair(), "choice": {"No": ["0x2"]}})
    }
}

fn assert_rejected(revision: u8, primary_type: &str, message: Value) {
    let document = document(revision, primary_type, message);
    assert!(
        hash(&document).is_err(),
        "revision {revision} primary type {primary_type:?} must be rejected"
    );
    assert!(
        encode_typed_data_value(&document.to_string(), &[]).is_err(),
        "revision {revision} primary type {primary_type:?} must be rejected per value"
    );
}

#[test]
fn declared_struct_primary_types_hash() {
    for revision in [0, 1] {
        hash(&document(revision, "Msg", msg(revision))).expect("Msg must hash");
        hash(&document(revision, "Pair", pair())).expect("Pair must hash");
    }
}

#[test]
fn domain_primary_type_still_hashes() {
    hash(&document(
        0,
        "StarkNetDomain",
        json!({"name": "Example", "version": "1", "chainId": "SN_MAIN"}),
    ))
    .expect("revision 0 domain primary type must hash");
    hash(&document(
        1,
        "StarknetDomain",
        json!({"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"}),
    ))
    .expect("revision 1 domain primary type must hash");
}

#[test]
fn built_in_primary_types_are_rejected() {
    for revision in [0, 1] {
        assert_rejected(revision, "felt", json!("0x1"));
        assert_rejected(revision, "selector", json!("transfer"));
        assert_rejected(revision, "string", json!("hello"));
        assert_rejected(revision, "bool", json!(true));
    }
    assert_rejected(1, "shortstring", json!("hello"));
    assert_rejected(1, "ContractAddress", json!("0x1"));
    assert_rejected(1, "u128", json!("1"));
    assert_rejected(1, "i128", json!("-1"));
    assert_rejected(1, "timestamp", json!("1"));
}

#[test]
fn array_primary_types_are_rejected() {
    for revision in [0, 1] {
        assert_rejected(revision, "felt*", json!(["0x1", "0x2"]));
        assert_rejected(revision, "felt*", json!([]));
        assert_rejected(revision, "Pair*", json!([pair(), pair()]));
        assert_rejected(revision, "Msg*", json!([msg(revision)]));
    }
}

#[test]
fn preset_primary_types_are_rejected() {
    assert_rejected(1, "u256", json!({"low": "0x1", "high": "0x2"}));
    assert_rejected(
        1,
        "TokenAmount",
        json!({"token_address": "0x1", "amount": {"low": "0x1", "high": "0x0"}}),
    );
    assert_rejected(
        1,
        "NftId",
        json!({"collection_address": "0x1", "token_id": {"low": "0x1", "high": "0x0"}}),
    );
}

#[test]
fn enum_and_merkle_tree_primary_types_are_rejected() {
    assert_rejected(1, "Choice", json!({"No": ["0x2"]}));
    assert_rejected(1, "enum", json!({"No": ["0x2"]}));
    for revision in [0, 1] {
        assert_rejected(revision, "merkletree", json!(["0x1", "0x2"]));
    }
}

#[test]
fn undeclared_primary_types_are_rejected() {
    for revision in [0, 1] {
        assert_rejected(revision, "Missing", msg(revision));
        assert_rejected(revision, "", msg(revision));
    }
}

#[test]
fn non_string_primary_types_are_rejected() {
    for revision in [0, 1] {
        let mut document = document(revision, "Msg", msg(revision));
        for primary_type in [
            json!(null),
            json!(1),
            json!(["Msg"]),
            json!({"name": "Msg"}),
        ] {
            document["primaryType"] = primary_type;
            assert!(hash(&document).is_err());
        }
    }
}
