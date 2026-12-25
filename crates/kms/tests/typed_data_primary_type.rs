//! The primary type of a typed-data document must be hashed as a struct: a
//! struct that `types` declares, a revision 1 preset, or the domain type.
//! starknet.js hashes the message as a struct of the primary type; the
//! expected hashes here are from starknet.js 11.14.2 for the same documents.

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
            "domain": domain(0),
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
            "domain": domain(1),
            "message": message
        })
    }
}

fn domain(revision: u8) -> Value {
    if revision == 0 {
        json!({"name": "Example", "version": "1", "chainId": "SN_MAIN"})
    } else {
        json!({"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"})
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

fn assert_hashes(revision: u8, primary_type: &str, message: Value, expected: &str) {
    assert_eq!(
        hash(&document(revision, primary_type, message)).expect("document must hash"),
        Felt::from_hex(expected).expect("expected hash is hex"),
        "revision {revision} primary type {primary_type:?}"
    );
}

fn assert_invalid(result: krusty_kms_common::Result<Felt>, what: &str) {
    let error = result.expect_err(what);
    assert!(
        error
            .to_string()
            .contains("typed data is not valid canonical SNIP-12"),
        "{what}: unexpected error {error}"
    );
}

fn assert_rejected(revision: u8, primary_type: &str, message: Value) {
    let document = document(revision, primary_type, message);
    let what = format!("revision {revision} primary type {primary_type:?} must be rejected");
    assert_invalid(hash(&document), &what);
    assert_invalid(encode_typed_data_value(&document.to_string(), &[]), &what);
}

#[test]
fn declared_struct_primary_types_match_starknet_js() {
    assert_hashes(
        0,
        "Msg",
        msg(0),
        "0x3d513becb9b2af12e795ddee5d31a3bd341d9ac1a983a75ec9dcafe5dbb603b",
    );
    assert_hashes(
        0,
        "Pair",
        pair(),
        "0x3df6d0bfac461605ea6ff17cb095b31ed1be13f120f26b987cef2f4c834b443",
    );
    assert_hashes(
        1,
        "Msg",
        msg(1),
        "0x3d8759a3888dca12e9ddb4fd58b51e6c2dd5a833aea1dd7c7a4de3f7e276d38",
    );
    assert_hashes(
        1,
        "Pair",
        pair(),
        "0x5fd8e1a9a70a346433915d377511bb94d9e6883c0ae32648acac3550377de64",
    );
}

#[test]
fn domain_primary_type_matches_starknet_js() {
    assert_hashes(
        0,
        "StarkNetDomain",
        domain(0),
        "0x6f32500ab1c9917e84e5d1ab1b479045c8c7979192c75ad5ef3a11bad923fbf",
    );
    assert_hashes(
        1,
        "StarknetDomain",
        domain(1),
        "0x3b41055eb420697c6e81c528c0ab35656041994f51d76e1a7ea2a48a8647024",
    );
}

/// starknet.js hashes an undeclared revision 1 preset as its preset struct.
#[test]
fn revision_1_preset_primary_types_match_starknet_js() {
    assert_hashes(
        1,
        "u256",
        pair(),
        "0x6de9eee48995154989e4fb2fa6ca174fcec0c942b7d97f0bcdeac4deb8060c8",
    );
    assert_hashes(
        1,
        "TokenAmount",
        json!({"token_address": "0x1", "amount": {"low": "0x1", "high": "0x0"}}),
        "0x3a516e13e409a6ca92f77fbc2fa33359d6e25e192317e51a5a78a1a38d4369",
    );
    assert_hashes(
        1,
        "NftId",
        json!({"collection_address": "0x1", "token_id": {"low": "0x1", "high": "0x0"}}),
        "0x609a5e865fff28ac735b8e20392c2f5c82724d5e059c141ee64cc7634b7a114",
    );
}

#[test]
fn basic_primary_types_are_rejected() {
    for revision in [0, 1] {
        assert_rejected(revision, "felt", json!("0x1"));
        assert_rejected(revision, "selector", json!("transfer"));
        assert_rejected(revision, "string", json!("hello"));
        assert_rejected(revision, "bool", json!(true));
    }
    assert_rejected(1, "shortstring", json!("hello"));
    assert_rejected(1, "ContractAddress", json!("0x1"));
    assert_rejected(1, "ClassHash", json!("0x1"));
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
fn declared_enum_primary_type_is_rejected() {
    assert_rejected(1, "Choice", json!({"No": ["0x2"]}));
    assert_rejected(1, "Choice", json!({"Yes": [], "No": ["0x2"]}));
}

/// These were refused before the struct requirement too; they are pinned so
/// they stay refused.
#[test]
fn other_non_struct_primary_types_stay_rejected() {
    assert_rejected(0, "u256", pair());
    assert_rejected(1, "enum", json!({"No": ["0x2"]}));
    assert_rejected(0, "StarknetDomain", domain(1));
    assert_rejected(1, "StarkNetDomain", domain(0));
    for revision in [0, 1] {
        assert_rejected(revision, "merkletree", json!(["0x1", "0x2"]));
        assert_rejected(revision, "Missing", msg(revision));
        assert_rejected(revision, "", msg(revision));
        assert_rejected(revision, " Msg", msg(revision));
        assert_rejected(revision, "Msg ", msg(revision));
    }
}

#[test]
fn empty_struct_primary_type_stays_rejected() {
    for revision in [0, 1] {
        let mut document = document(revision, "Empty", json!({}));
        document["types"]["Empty"] = json!([]);
        assert_invalid(hash(&document), "an empty struct primary type");
        assert_invalid(
            encode_typed_data_value(&document.to_string(), &[]),
            "an empty struct primary type per value",
        );
    }
}

#[test]
fn non_string_primary_types_stay_rejected() {
    for revision in [0, 1] {
        let mut document = document(revision, "Msg", msg(revision));
        for primary_type in [
            json!(null),
            json!(1),
            json!(["Msg"]),
            json!({"name": "Msg"}),
        ] {
            document["primaryType"] = primary_type;
            assert_invalid(hash(&document), "a non-string primary type");
            assert_invalid(
                encode_typed_data_value(&document.to_string(), &[]),
                "a non-string primary type per value",
            );
        }
    }
}
