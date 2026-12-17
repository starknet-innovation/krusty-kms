//! Only `()` is a unit variant: a tuple with an empty slot is refused, never
//! hashed with starknet.js's zero for the empty subtype.

use krusty_kms::compute_typed_data_message_hash;
use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

fn document(variant_type: &str, selected: &str, values: Value) -> Value {
    json!({
        "types": {
            "StarknetDomain": [
                {"name": "name", "type": "shortstring"},
                {"name": "version", "type": "shortstring"},
                {"name": "chainId", "type": "shortstring"},
                {"name": "revision", "type": "shortstring"}
            ],
            "Msg": [{"name": "c", "type": "enum", "contains": "C"}],
            "C": [{"name": "V", "type": variant_type}, {"name": "U", "type": "()"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "X", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": {"c": {selected: values}}
    })
}

fn hashes(document: &Value) -> bool {
    compute_typed_data_message_hash(&document.to_string(), &Felt::from_hex_unchecked("0x1234"))
        .is_ok()
}

#[test]
fn a_unit_variant_beside_a_payload_variant_hashes() {
    assert!(hashes(&document("(felt)", "U", json!([]))));
    assert!(hashes(&document("(felt)", "V", json!(["0x5"]))));
}

#[test]
fn a_tuple_with_an_empty_slot_is_refused() {
    for variant_type in ["(felt,)", "(,felt)", "( )", "(,)"] {
        for (selected, values) in [("V", json!(["0x5"])), ("V", json!([])), ("U", json!([]))] {
            assert!(
                !hashes(&document(variant_type, selected, values)),
                "{variant_type} with {selected} selected"
            );
        }
    }
}
