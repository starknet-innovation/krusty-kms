//! Typed-data documents the SNIP-12 compatibility layer must reject, or may
//! accept only with the digest it would have without them: domain-type
//! shapes, built-in type names, and types that declare a member name twice.
//! These pin fail-closed behavior around starknet.js-compatible hashing.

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

fn v1_document() -> Value {
    json!({
        "types": {
            "StarknetDomain": v1_domain_type(),
            "Msg": [{"name": "a", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": {"a": "0x1"}
    })
}

#[test]
fn unused_legacy_domain_type_is_ignored_but_a_reference_to_it_is_rejected() {
    let mut document = v1_document();
    let control = hash(&document).expect("control document must hash");

    document["types"]["StarkNetDomain"] = v0_domain_type(false);
    assert_eq!(hash(&document).unwrap(), control);

    // The four-field legacy shape is a valid legacy domain type too.
    let mut with_revision = document.clone();
    with_revision["types"]["StarkNetDomain"] = v0_domain_type(true);
    assert_eq!(hash(&with_revision).unwrap(), control);

    // Unused, but still checked: a member name may not repeat.
    let mut repeated = document.clone();
    repeated["types"]["StarkNetDomain"][1]["name"] = json!("name");
    assert!(hash(&repeated).is_err());

    document["types"]["Msg"] = json!([{"name": "d", "type": "StarkNetDomain"}]);
    document["message"] = json!({"d": {"name": "Example", "version": "1", "chainId": "SN_MAIN"}});
    assert!(hash(&document).is_err());
}

#[test]
fn unused_revision_1_domain_type_is_ignored_in_a_legacy_document() {
    let mut document = json!({
        "types": {
            "StarkNetDomain": v0_domain_type(false),
            "Msg": [{"name": "a", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN"},
        "message": {"a": "0x1"}
    });
    let control = hash(&document).expect("control document must hash");
    document["types"]["StarknetDomain"] = v1_domain_type();
    assert_eq!(hash(&document).unwrap(), control);
}

#[test]
fn unused_empty_struct_is_ignored_but_a_reference_to_it_is_rejected() {
    let mut document = v1_document();
    let control = hash(&document).expect("control document must hash");

    document["types"]["Unused"] = json!([]);
    assert_eq!(hash(&document).unwrap(), control);

    document["types"]["Msg"] = json!([{"name": "u", "type": "Unused"}]);
    document["message"] = json!({"u": {}});
    assert!(hash(&document).is_err());
}

#[test]
fn domain_values_the_domain_type_does_not_declare_are_rejected() {
    // Only an undeclared revision is tolerated, because it selects the
    // revision. Any other undeclared value would be displayed but unsigned.
    for field in ["name", "version", "chainId"] {
        let mut document = v1_document();
        let fields = document["types"]["StarknetDomain"].as_array_mut().unwrap();
        fields.retain(|f| f["name"] != field);
        assert!(hash(&document).is_err(), "{field}");
    }
}

#[test]
fn declared_domain_fields_without_values_are_rejected() {
    for field in ["name", "version", "chainId"] {
        let mut document = v1_document();
        document["domain"].as_object_mut().unwrap().remove(field);
        assert!(hash(&document).is_err(), "{field}");
    }
}

#[test]
fn unsupported_domain_type_declarations_are_rejected() {
    let declarations = [
        json!([]),
        json!([{"name": "name", "type": "shortstring"}, {"name": "name", "type": "shortstring"}]),
        json!([{"name": "verifyingContract", "type": "felt"}]),
        json!([{"name": "name", "type": "string"}]),
        json!([{"name": "name", "type": "Msg"}]),
        json!([{"name": "Variant", "type": "enum", "contains": "Msg"}]),
    ];
    for declaration in declarations {
        let mut document = v1_document();
        document["types"]["StarknetDomain"] = declaration.clone();
        document["domain"] = json!({"name": "Example", "revision": "1"});
        assert!(hash(&document).is_err(), "{declaration}");
    }

    // Revision 0 has no shortstring type.
    let mut document = json!({
        "types": {
            "StarkNetDomain": v0_domain_type(false),
            "Msg": [{"name": "a", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN"},
        "message": {"a": "0x1"}
    });
    hash(&document).expect("control document must hash");
    document["types"]["StarkNetDomain"][0]["type"] = json!("shortstring");
    assert!(hash(&document).is_err());
}

#[test]
fn domain_type_for_the_selected_revision_is_required() {
    let mut document = v1_document();
    let domain_type = document["types"]
        .as_object_mut()
        .unwrap()
        .remove("StarknetDomain")
        .unwrap();
    document["types"]["StarkNetDomain"] = domain_type;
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

fn v1_document_with(types: Value, message: Value) -> Value {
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
    let control = v1_document_with(
        json!({"Msg": [{"name": "a", "type": "felt"}, {"name": "b", "type": "felt"}]}),
        json!({"a": "0x1", "b": "0x2"}),
    );
    hash(&control).expect("control document must hash");

    let mut repeated = control.clone();
    repeated["types"]["Msg"][1]["name"] = json!("a");
    assert!(hash(&repeated).is_err());

    // A member written as a positional array is rejected in any case.
    for members in [
        json!([["a", "felt", null], ["a", "felt", null]]),
        json!([{"name": "a", "type": "felt"}, ["a", "felt", null]]),
    ] {
        let mut positional = control.clone();
        positional["types"]["Msg"] = members;
        assert!(hash(&positional).is_err());
    }

    // Also rejected in a type the message never reaches.
    let mut unused = control;
    unused["types"]["Unused"] =
        json!([{"name": "a", "type": "felt"}, {"name": "a", "type": "u128"}]);
    assert!(hash(&unused).is_err());
}

#[test]
fn enum_declaring_a_variant_name_twice_is_rejected() {
    let control = v1_document_with(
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

    let mut positional = control;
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

    // A user type named after a revision 1 preset is refused even here:
    // starknet.js hashes the declaration, the pinned decoder the preset.
    let mut preset_name = control;
    preset_name["types"]["u256"] =
        json!([{"name": "low", "type": "felt"}, {"name": "high", "type": "felt"}]);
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

        let document = v1_document_with(types, message);
        assert!(hash(&document).is_err(), "positional={positional}");
    }
}

#[test]
fn built_in_and_preset_type_names_cannot_be_declared() {
    // starknet.js would let these shadow the built-in type, or reject them;
    // the pinned decoder would hash the built-in type instead.
    for name in [
        "felt",
        "shortstring",
        "selector",
        "string",
        "bool",
        "u128",
        "i128",
        "u256",
        "ContractAddress",
        "ClassHash",
        "timestamp",
        "merkletree",
        "enum",
        "TokenAmount",
        "NftId",
    ] {
        for definition in [json!([]), json!([{"name": "x", "type": "bool"}])] {
            let mut document = v1_document();
            hash(&document).expect("control document must hash");
            document["types"][name] = definition.clone();
            assert!(hash(&document).is_err(), "{name}: {definition}");
        }
    }
}

#[test]
fn type_names_ending_in_star_cannot_be_declared() {
    // starknet.js resolves `felt*` to a declared type of that name before the
    // array; the pinned decoder always reads it as an array.
    let v0_domain = json!({"name": "Example", "version": "1", "chainId": "SN_MAIN"});
    let v1_domain =
        json!({"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"});
    for (domain_name, domain_type, domain) in [
        ("StarkNetDomain", v0_domain_type(false), v0_domain),
        ("StarknetDomain", v1_domain_type(), v1_domain),
    ] {
        for (name, value) in [("felt*", json!(["0x5"])), ("Foo*", json!([{"x": "0x5"}]))] {
            let mut types = json!({"Msg": [{"name": "a", "type": name}], "Foo": [{"name": "x", "type": "felt"}]});
            types[domain_name] = domain_type.clone();
            let mut document = json!({"types": types, "primaryType": "Msg", "domain": domain, "message": {"a": value}});
            hash(&document).expect("control document must hash");
            for definition in [json!([]), json!([{"name": "length", "type": "felt"}])] {
                document["types"][name] = definition.clone();
                assert!(
                    hash(&document).is_err(),
                    "{domain_name} {name}: {definition}"
                );
            }
        }
    }
}

#[test]
fn whitespace_padded_type_names_cannot_be_declared() {
    // starknet.js looks up `( Foo)`'s element as ` Foo`; the pinned decoder
    // trims it to `Foo`. names_parse_alike refuses the variant itself.
    for (padded, element, value) in [
        (" Foo", "Foo", json!({"x": "0x5"})),
        ("felt ", "felt", json!("0x5")),
        (" u256", "u256", json!({"low": "0x5", "high": "0x0"})),
    ] {
        let mut document = json!({
            "types": {
                "StarknetDomain": v1_domain_type(),
                "Msg": [{"name": "e", "type": "enum", "contains": "E"}],
                "E": [{"name": "V", "type": format!("({padded})")}],
                "Foo": [{"name": "x", "type": "felt"}]
            },
            "primaryType": "Msg",
            "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
            "message": {"e": {"V": [value]}}
        });
        assert!(hash(&document).is_err(), "({padded})");
        for definition in [json!([]), json!([{"name": "x", "type": element}])] {
            document["types"][padded] = definition.clone();
            assert!(hash(&document).is_err(), "{padded:?}: {definition}");
        }
    }
}

#[test]
fn numeric_revision_0_is_rejected() {
    for with_revision in [false, true] {
        let mut document = json!({
            "types": {
                "StarkNetDomain": v0_domain_type(with_revision),
                "Msg": [{"name": "a", "type": "felt"}]
            },
            "primaryType": "Msg",
            "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "0"},
            "message": {"a": "0x1"}
        });
        hash(&document).expect("control document must hash");
        document["domain"]["revision"] = json!(0);
        assert!(hash(&document).is_err(), "with_revision={with_revision}");
    }
}

#[test]
fn explicit_null_domain_values_are_rejected() {
    for field in ["name", "version", "chainId"] {
        let mut document = v1_document();
        let fields = document["types"]["StarknetDomain"].as_array_mut().unwrap();
        fields.retain(|f| f["name"] != field);
        document["domain"].as_object_mut().unwrap().remove(field);
        hash(&document).expect("control document must hash");
        document["domain"][field] = Value::Null;
        assert!(hash(&document).is_err(), "{field}");
    }
}

#[test]
fn domain_type_referenced_by_a_message_field_is_rejected() {
    // The decoder sees only the canonical domain type, so a field of that type
    // must never hash: it would differ from starknet.js for this declaration.
    let reordered = json!([
        {"name": "chainId", "type": "shortstring"},
        {"name": "name", "type": "shortstring"},
        {"name": "version", "type": "shortstring"},
        {"name": "revision", "type": "shortstring"}
    ]);
    let domain_value =
        json!({"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"});

    // Each shape hashes with the same struct under another name, so only the
    // domain reference is refused.
    for (name, refusal) in [("Dom", false), ("StarknetDomain", true)] {
        let cases = [
            (
                json!([{"name": "d", "type": name}]),
                json!({"d": domain_value}),
            ),
            (
                json!([{"name": "d", "type": format!("{name}*")}]),
                json!({"d": [domain_value]}),
            ),
            (
                json!([{"name": "e", "type": "enum", "contains": "E"}]),
                json!({"e": {"B": ["0x1", domain_value]}}),
            ),
        ];
        for (msg_type, message) in cases {
            let mut document = v1_document();
            document["types"]["StarknetDomain"] = reordered.clone();
            document["types"]["Dom"] = reordered.clone();
            document["types"]["E"] = json!([{"name": "B", "type": format!("(felt,{name})")}]);
            document["types"]["Msg"] = msg_type;
            document["message"] = message;
            assert_eq!(hash(&document).is_err(), refusal, "{name}: {document}");
        }
    }

    // A domain primary type is hashed from its declared type (starknet.js
    // 10.8.0 digest).
    let mut document = v1_document();
    document["types"]["StarknetDomain"] = reordered;
    document["primaryType"] = json!("StarknetDomain");
    document["message"] = domain_value;
    assert_eq!(
        hash(&document).unwrap(),
        Felt::from_hex_unchecked(
            "0x6dedea56066699aa9cb3b8ba1af7b096732fe846f32b2cb89fb28e80c95e5fa"
        )
    );
}
