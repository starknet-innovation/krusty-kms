//! Typed-data documents rejected before the starknet.js compatibility
//! encoder runs: domain-type shapes the pinned SNIP-12 decoder refuses, and
//! types that declare a member name twice. These pin fail-closed behavior
//! the compatibility layer relies on.

use krusty_kms::compute_typed_data_message_hash;
use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

fn hash(document: &Value) -> krusty_kms_common::Result<Felt> {
    compute_typed_data_message_hash(&document.to_string(), &Felt::from(0x1234_u32))
}

fn v1_domain_type() -> Value {
    json!([
        {"name": "name", "type": "shortstring"},
        {"name": "version", "type": "shortstring"},
        {"name": "chainId", "type": "shortstring"},
        {"name": "revision", "type": "shortstring"}
    ])
}

fn v0_domain_type(with_revision: bool) -> Value {
    let mut fields = vec![
        json!({"name": "name", "type": "felt"}),
        json!({"name": "version", "type": "felt"}),
        json!({"name": "chainId", "type": "felt"}),
    ];
    if with_revision {
        fields.push(json!({"name": "revision", "type": "felt"}));
    }
    Value::Array(fields)
}

#[test]
fn revision_1_document_with_both_domain_types_is_rejected() {
    let mut document = json!({
        "types": {
            "StarknetDomain": v1_domain_type(),
            "Msg": [{"name": "a", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": {"a": "0x1"}
    });
    hash(&document).expect("control document must hash");

    document["types"]["StarkNetDomain"] = v0_domain_type(false);
    assert!(hash(&document).is_err());
}

#[test]
fn legacy_domain_referenced_by_a_message_type_is_rejected() {
    for with_revision in [false, true] {
        let domain = if with_revision {
            json!({"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "0"})
        } else {
            json!({"name": "Example", "version": "1", "chainId": "SN_MAIN"})
        };
        let mut document = json!({
            "types": {
                "StarkNetDomain": v0_domain_type(with_revision),
                "Msg": [{"name": "a", "type": "felt"}]
            },
            "primaryType": "Msg",
            "domain": domain,
            "message": {"a": "0x1"}
        });
        hash(&document).expect("control document must hash");

        document["types"]["Msg"] = json!([{"name": "d", "type": "StarkNetDomain"}]);
        document["message"] = json!({"d": domain});
        assert!(hash(&document).is_err(), "with_revision={with_revision}");

        document["types"]["Msg"] = json!([{"name": "d", "type": "StarkNetDomain*"}]);
        document["message"] = json!({"d": [domain]});
        assert!(
            hash(&document).is_err(),
            "array, with_revision={with_revision}"
        );
    }
}

fn v1_document(types: Value, message: Value) -> Value {
    let mut types = types;
    types["StarknetDomain"] = v1_domain_type();
    json!({
        "types": types,
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": message
    })
}

#[test]
fn struct_declaring_a_field_name_twice_is_rejected() {
    let control = v1_document(
        json!({"Msg": [{"name": "a", "type": "felt"}, {"name": "b", "type": "felt"}]}),
        json!({"a": "0x1", "b": "0x2"}),
    );
    hash(&control).expect("control document must hash");

    let mut repeated = control.clone();
    repeated["types"]["Msg"][1]["name"] = json!("a");
    assert!(hash(&repeated).is_err());

    // The decoder also reads a member written as a positional array.
    for members in [
        json!([["a", "felt", null], ["a", "felt", null]]),
        json!([{"name": "a", "type": "felt"}, ["a", "felt", null]]),
    ] {
        let mut positional = control.clone();
        positional["types"]["Msg"] = members;
        assert!(hash(&positional).is_err());
    }

    // A positional member is fine while the names stay distinct.
    let mut distinct = control.clone();
    distinct["types"]["Msg"] = json!([["a", "felt", null], ["b", "felt", null]]);
    assert_eq!(hash(&distinct).unwrap(), hash(&control).unwrap());

    // Also rejected in a type the message never reaches.
    let mut unused = control;
    unused["types"]["Unused"] =
        json!([{"name": "a", "type": "felt"}, {"name": "a", "type": "u128"}]);
    assert!(hash(&unused).is_err());
}

#[test]
fn enum_declaring_a_variant_name_twice_is_rejected() {
    let control = v1_document(
        json!({
            "Msg": [{"name": "choice", "type": "enum", "contains": "Choice"}],
            "Choice": [{"name": "Yes", "type": "()"}, {"name": "No", "type": "(felt)"}]
        }),
        json!({"choice": {"Yes": []}}),
    );
    hash(&control).expect("control document must hash");

    let mut repeated = control.clone();
    repeated["types"]["Choice"][1]["name"] = json!("Yes");
    assert!(hash(&repeated).is_err());

    let mut positional = control.clone();
    positional["types"]["Choice"] = json!([["Yes", "()", null], ["No", "(felt)", null]]);
    assert_eq!(hash(&positional).unwrap(), hash(&control).unwrap());
    positional["types"]["Choice"] = json!([["Yes", "()", null], ["Yes", "(felt)", null]]);
    assert!(hash(&positional).is_err());
}

#[test]
fn legacy_struct_declaring_a_field_name_twice_is_rejected() {
    let control = json!({
        "types": {
            "StarkNetDomain": v0_domain_type(false),
            "Msg": [{"name": "a", "type": "felt"}, {"name": "b", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN"},
        "message": {"a": "0x1", "b": "0x2"}
    });
    hash(&control).expect("control document must hash");

    let mut repeated = control.clone();
    repeated["types"]["Msg"][1]["name"] = json!("a");
    assert!(hash(&repeated).is_err());

    // A user type may reuse a name that is built in from revision 1 on.
    let mut preset_name = control;
    preset_name["types"]["u256"] =
        json!([{"name": "low", "type": "felt"}, {"name": "high", "type": "felt"}]);
    hash(&preset_name).expect("distinct members must hash");
    preset_name["types"]["u256"][1]["name"] = json!("low");
    assert!(hash(&preset_name).is_err());
}

#[test]
fn nested_types_with_repeated_field_names_fail_fast() {
    // Every level of a chain of nested types declares `x` twice.
    for positional in [false, true] {
        let depth = 20;
        let mut types = json!({});
        let mut message = json!({"v": "0x1"});
        for level in 0..depth {
            let next = if level + 1 == depth {
                "Leaf".to_owned()
            } else {
                format!("T{}", level + 1)
            };
            let name = if level == 0 {
                "Msg".to_owned()
            } else {
                format!("T{level}")
            };
            let member = if positional {
                json!(["x", next, null])
            } else {
                json!({"name": "x", "type": next})
            };
            types[name] = json!([member, member]);
            message = json!({"x": message, "decoy": "0x0"});
        }
        types["Leaf"] = json!([{"name": "v", "type": "felt"}]);

        let document = v1_document(types, message);
        assert!(hash(&document).is_err(), "positional={positional}");
    }
}
