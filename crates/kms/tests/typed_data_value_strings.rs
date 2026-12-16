//! String values starknet.js 10.8.0 encodes differently from the pinned
//! encoder must be refused; the forms both read alike keep their digests.

use krusty_kms::compute_typed_data_message_hash;
use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

fn document(revision: u8, field_type: &str, value: &str) -> Value {
    let (domain_name, domain_type, mut domain) = if revision == 0 {
        (
            "StarkNetDomain",
            json!([
                {"name": "name", "type": "felt"},
                {"name": "version", "type": "felt"},
                {"name": "chainId", "type": "felt"}
            ]),
            json!({"name": "App", "version": "1", "chainId": "SN_MAIN"}),
        )
    } else {
        (
            "StarknetDomain",
            json!([
                {"name": "name", "type": "shortstring"},
                {"name": "version", "type": "shortstring"},
                {"name": "chainId", "type": "shortstring"},
                {"name": "revision", "type": "shortstring"}
            ]),
            json!({"name": "App", "version": "1", "chainId": "SN_MAIN", "revision": "1"}),
        )
    };
    let mut types = json!({"Msg": [{"name": "a", "type": field_type}]});
    types[domain_name] = domain_type;
    if field_type == "domain" {
        types["Msg"] = json!([{"name": "a", "type": "felt"}]);
        domain["name"] = json!(value);
        return json!({"types": types, "primaryType": "Msg", "domain": domain, "message": {"a": "0x1"}});
    }
    json!({"types": types, "primaryType": "Msg", "domain": domain, "message": {"a": value}})
}

fn hash(document: &Value) -> krusty_kms_common::Result<Felt> {
    compute_typed_data_message_hash(&document.to_string(), &Felt::from_hex_unchecked("0x123"))
}

#[test]
fn values_read_alike_keep_the_starknet_js_digest() {
    for (revision, field_type, value, expected) in [
        (
            1,
            "felt",
            "0X5",
            "0x479381200a366c5be74a3d5ae4c19cbb3b5ecad6953f8cd03da1fedf36999e4",
        ),
        (
            1,
            "felt",
            "",
            "0x784505fb0d4104c1060cae154d6881a35d634bc8c4ec6c660b8c75bb94ac397",
        ),
        (
            0,
            "felt",
            "hello",
            "0x543cb388e047af013fb69f53feab4962d5c95723b5ef0701752303fd3d529f",
        ),
        (
            0,
            "string",
            "hello",
            "0x72ed238809b4fde7ebedb17bebf0d26d3478cbd0d3d2296997a2cd2fe88a021",
        ),
        (
            1,
            "string",
            "line one, line two",
            "0x4f22e9111b070d90bac6f22365118f696d8cc7e4e437c606301ad4c18ca5ca6",
        ),
        (
            1,
            "u128",
            "0x5",
            "0x103bf2e458a0a15b0356d88051100af511cb4377b1ad00ad1e0468e192873bc",
        ),
    ] {
        assert_eq!(
            hash(&document(revision, field_type, value)).unwrap(),
            Felt::from_hex_unchecked(expected),
            "{revision} {field_type} {value:?}"
        );
    }
}

#[test]
fn values_read_apart_are_refused() {
    let felt_like = [
        " 5", "5 ", "\t5", "\n5", " ", "+5", "-5", "0b101", "0B101", "0o7", "0O7", " 0x5",
    ];
    for revision in [0, 1] {
        for field_type in ["felt", "domain"] {
            for value in felt_like {
                assert!(
                    hash(&document(revision, field_type, value)).is_err(),
                    "{revision} {field_type} {value:?}"
                );
            }
        }
        for field_type in ["felt", "string", "domain"] {
            for value in ["a\nb", "a\rb", "a\u{1}b", "a\u{f}b", "\0"] {
                assert!(
                    hash(&document(revision, field_type, value)).is_err(),
                    "{revision} {field_type} {value:?}"
                );
            }
        }
        assert!(hash(&document(revision, "u128", "0x+5")).is_err());
    }
    for value in ["5", "0x5", "0X5", "007", " 5", "0b1"] {
        assert!(hash(&document(0, "string", value)).is_err(), "{value:?}");
    }
    for value in felt_like {
        assert!(
            hash(&document(1, "shortstring", value)).is_err(),
            "{value:?}"
        );
    }
}
