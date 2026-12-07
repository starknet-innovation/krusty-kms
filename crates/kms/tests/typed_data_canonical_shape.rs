//! Typed data must use the object form for the envelope, the domain and
//! every declared member. The decoders would also read each of them from a
//! JSON array of its fields; that form is rejected.

use krusty_kms::compute_typed_data_message_hash;
use serde_json::{json, Value};
use starknet_rust_core::types::TypedData;
use starknet_types_core::felt::Felt;

const ACCOUNT: Felt = Felt::from_hex_unchecked("0x1234");

fn hash(document: &Value) -> krusty_kms_common::Result<Felt> {
    compute_typed_data_message_hash(&document.to_string(), &ACCOUNT)
}

fn domain_type() -> Value {
    json!([
        {"name": "name", "type": "shortstring"},
        {"name": "version", "type": "shortstring"},
        {"name": "chainId", "type": "shortstring"},
        {"name": "revision", "type": "shortstring"}
    ])
}

fn control() -> Value {
    json!({
        "types": {
            "StarknetDomain": domain_type(),
            "Msg": [
                {"name": "a", "type": "felt"},
                {"name": "choice", "type": "enum", "contains": "Choice"}
            ],
            "Choice": [{"name": "Yes", "type": "()"}, {"name": "No", "type": "(felt)"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": {"a": "0x1", "choice": {"No": ["0x2"]}}
    })
}

#[test]
fn positional_envelope_is_rejected() {
    let control = control();
    hash(&control).expect("control document must hash");

    let positional = json!([
        control["types"],
        control["domain"],
        control["primaryType"],
        control["message"]
    ]);
    assert!(hash(&positional).is_err());
}

#[test]
fn positional_domain_is_rejected() {
    let mut document = control();
    document["domain"] = json!(["Example", "1", "SN_MAIN", "1"]);
    assert!(hash(&document).is_err());

    // Revision 0, where the domain has no revision field.
    let mut legacy = json!({
        "types": {
            "StarkNetDomain": [
                {"name": "name", "type": "felt"},
                {"name": "version", "type": "felt"},
                {"name": "chainId", "type": "felt"}
            ],
            "Msg": [{"name": "a", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN"},
        "message": {"a": "0x1"}
    });
    hash(&legacy).expect("control document must hash");
    legacy["domain"] = json!(["Example", "1", "SN_MAIN"]);
    assert!(hash(&legacy).is_err());
}

#[test]
fn positional_members_are_rejected() {
    let replacements = [
        ("Msg", 0, json!(["a", "felt", null])),
        ("Msg", 1, json!(["choice", "enum", "Choice"])),
        ("Choice", 0, json!(["Yes", "()", null])),
        (
            "StarknetDomain",
            3,
            json!(["revision", "shortstring", null]),
        ),
    ];
    for (type_name, index, member) in replacements {
        let mut document = control();
        document["types"][type_name][index] = member;
        assert!(hash(&document).is_err(), "{type_name}[{index}]");
    }

    // Also in a type the message never reaches.
    let mut unused = control();
    unused["types"]["Unused"] = json!([["a", "felt", null]]);
    assert!(hash(&unused).is_err());
}

#[test]
fn types_that_are_not_member_lists_are_rejected() {
    for types in [json!([]), json!("Msg"), json!(null)] {
        let mut document = control();
        document["types"] = types;
        assert!(hash(&document).is_err());
    }
    for members in [
        json!({"name": "a", "type": "felt"}),
        json!("felt"),
        json!(null),
    ] {
        let mut document = control();
        document["types"]["Msg"] = members;
        assert!(hash(&document).is_err());
    }
}

#[test]
fn repeated_values_of_one_type_match_the_reference_encoder() {
    // Each type hash is computed once and reused for later values of the
    // type. The result must not depend on that.
    let document = json!({
        "types": {
            "StarknetDomain": domain_type(),
            "Msg": [
                {"name": "first", "type": "Pair*"},
                {"name": "inner", "type": "Inner"},
                {"name": "second", "type": "Pair*"}
            ],
            "Pair": [{"name": "left", "type": "Inner"}, {"name": "right", "type": "Inner"}],
            "Inner": [{"name": "value", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": {
            "first": [
                {"left": {"value": "0x1"}, "right": {"value": "0x2"}},
                {"left": {"value": "0x3"}, "right": {"value": "0x4"}}
            ],
            "inner": {"value": "0x5"},
            "second": [{"left": {"value": "0x6"}, "right": {"value": "0x7"}}]
        }
    });
    let reference: TypedData = serde_json::from_value(document.clone()).unwrap();

    assert_eq!(
        hash(&document).unwrap(),
        reference.message_hash(ACCOUNT).unwrap()
    );
}
