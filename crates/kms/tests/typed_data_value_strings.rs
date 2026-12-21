//! String values starknet.js 10.8.0 encodes differently from the pinned
//! encoder must be refused (characters below U+0010 too, though 11.x encodes those
//! alike, because the two majors disagree); the forms both read alike keep
//! their digests.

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
        // `0X` followed by text is a short string to both.
        (
            1,
            "felt",
            "0Xample",
            "0x32f608e59834f51292ec9acb8296daaf58642ddf9ffc970b7d1c0c85ff0799",
        ),
        (
            1,
            "domain",
            "0Xample",
            "0x577a2670f42da527d8a15cef15357031669073f011895cad1937897fd2fcdf9",
        ),
        // starknet.js hashes the default entry point names like any other.
        (
            1,
            "selector",
            "__default__",
            "0x467a37a79ccf7c5ad3c8b1fac620f296c6c2c1b3d0ad5951f120a76e470e4ea",
        ),
        (
            1,
            "selector",
            "__l1_default__",
            "0x708fff7b837451ca8a94df8cfb5c9d38ce4166031aab6b8875c7e178b9d562a",
        ),
        (
            1,
            "selector",
            "transfer",
            "0x6a0f81c5be60348504dd64de8279436462b11af55c79835a5d06546b607f323",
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

#[test]
fn json_integers_javascript_rounds_are_refused() {
    let mut document = document(1, "felt", "0x1");
    document["message"]["a"] = json!(9_007_199_254_740_991_u64);
    assert_eq!(
        hash(&document).unwrap(),
        Felt::from_hex_unchecked(
            "0x3a755668cf0121d4fcb5f9929f6662caf1be456cde6e25f3e67ad6b9cd75e40"
        )
    );
    for number in [
        json!(9_007_199_254_740_993_u64),
        json!(-9_007_199_254_740_993_i64),
        json!(1.0),
    ] {
        document["message"]["a"] = number.clone();
        assert!(hash(&document).is_err(), "{number}");
    }
    // Anywhere in the document, including preset members.
    let mut preset = document;
    preset["types"]["Msg"] = json!([{"name": "a", "type": "u256"}]);
    preset["message"]["a"] = json!({"low": 9_007_199_254_740_993_u64, "high": 0});
    assert!(hash(&preset).is_err());
}

#[test]
fn values_at_or_above_the_prime_are_refused() {
    // P = 2^251 + 17 * 2^192 + 1. Numeric felt-like values must be below P.
    const P_HEX: &str = "0x800000000000011000000000000000000000000000000000000000000000001";
    const P_DEC: &str =
        "3618502788666131213697322783095070105623107215331596699973092056135872020481";
    const P_PLUS_5: &str =
        "3618502788666131213697322783095070105623107215331596699973092056135872020486";
    const TWO_P_PLUS_5: &str =
        "7237005577332262427394645566190140211246214430663193399946184112271744040967";
    for revision in [0, 1] {
        for (field_type, value) in [
            ("felt", P_PLUS_5),
            ("felt", TWO_P_PLUS_5),
            ("felt", P_HEX),
            (
                "felt",
                "0X800000000000011000000000000000000000000000000000000000000000001",
            ),
            ("shortstring", P_DEC),
            (
                "felt",
                "0x10000000000000000000000000000000000000000000000000000000000000005",
            ),
            ("ContractAddress", "-5"),
            ("ContractAddress", P_PLUS_5),
            ("ClassHash", P_HEX),
            ("selector", P_HEX),
            (
                "felt",
                "115792089237316195423570985008687907853269984665640564039457584007913129639936",
            ),
        ] {
            assert!(
                hash(&document(revision, field_type, value)).is_err(),
                "revision {revision} {field_type} {value}"
            );
        }
    }
    // Control: P - 1 is a felt and still hashes.
    let p_minus_1 = "0x800000000000011000000000000000000000000000000000000000000000000";
    for field_type in ["felt", "ContractAddress", "ClassHash", "selector"] {
        assert!(
            hash(&document(1, field_type, p_minus_1)).is_ok(),
            "{field_type}"
        );
    }
}

#[test]
fn preset_members_are_checked() {
    let with_preset = |field_type: &str, value: Value| {
        let mut document = document(1, field_type, "0x0");
        document["message"]["a"] = value;
        document
    };
    let u256 = json!({"low": "0x5", "high": "0x0"});
    assert!(hash(&with_preset("u256", u256.clone())).is_ok());
    assert!(hash(&with_preset(
        "TokenAmount",
        json!({"token_address": "0x5", "amount": u256})
    ))
    .is_ok());
    for (field_type, value) in [
        ("u256", json!({"low": "0x+5", "high": "0x0"})),
        (
            "TokenAmount",
            json!({"token_address": "-5", "amount": u256}),
        ),
        (
            "NftId",
            json!({"collection_address": "0x5", "token_id": {"low": "+5", "high": "0"}}),
        ),
    ] {
        assert!(
            hash(&with_preset(field_type, value.clone())).is_err(),
            "{value}"
        );
    }
}

/// A revision 1 document whose primary type `T0` depends on `T1`, ..., `Tn`
/// in a chain. Each member is an array, so the message is just `{"x": []}`
/// and is still valid, but hashing `T0`'s type walks the whole chain.
fn type_chain(n: usize) -> String {
    let mut document = document(1, "felt", "0x0");
    let types = document["types"].as_object_mut().unwrap();
    types.remove("Msg");
    for i in 0..n {
        types.insert(
            format!("T{i}"),
            json!([{"name": "x", "type": format!("T{}*", i + 1)}]),
        );
    }
    types.insert(format!("T{n}"), json!([{"name": "v", "type": "felt"}]));
    document["primaryType"] = json!("T0");
    document["message"] = json!({"x": []});
    document.to_string()
}

#[test]
fn declared_type_count_is_capped() {
    // On a 512 KiB thread, as on some mobile platforms.
    let run = |document: String| {
        std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                compute_typed_data_message_hash(&document, &Felt::from_hex_unchecked("0x123"))
            })
            .unwrap()
            .join()
            .unwrap()
    };
    // The domain plus T0..T126 is 128 types, the most accepted.
    assert!(run(type_chain(126)).is_ok());
    assert!(run(type_chain(127)).is_err());
    assert!(run(type_chain(6_000)).is_err());
}
