//! `encode_typed_data_value` against starknet.js 10.8 `typedData.encodeValue`.

use krusty_kms::{compute_typed_data_message_hash, encode_typed_data_value};
use serde_json::{json, Value};
use starknet_types_core::felt::Felt;

#[derive(serde::Deserialize)]
struct Fixture {
    documents: std::collections::HashMap<String, Value>,
    vectors: Vec<Vector>,
}

#[derive(serde::Deserialize)]
struct Vector {
    revision: String,
    path: Vec<String>,
    expected: String,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!(
        "fixtures/snip12_encode_value_starknet_js_vectors.json"
    ))
    .unwrap()
}

fn encode(document: &Value, path: &[&str]) -> krusty_kms_common::Result<Felt> {
    encode_typed_data_value(&document.to_string(), path)
}

#[test]
fn matches_starknet_js_encode_value() {
    let fixture = fixture();
    for vector in &fixture.vectors {
        let path: Vec<&str> = vector.path.iter().map(String::as_str).collect();
        let actual = encode(&fixture.documents[&vector.revision], &path)
            .unwrap_or_else(|error| panic!("{vector:?}: {error}", vector = vector.path));
        assert_eq!(
            actual,
            Felt::from_hex(&vector.expected).unwrap(),
            "revision {} {:?}",
            vector.revision,
            vector.path
        );
    }
}

#[test]
fn refuses_documents_the_message_hash_refuses() {
    let mut document = fixture().documents.remove("1").unwrap();
    document["message"]["legs"][0]["undeclared"] = json!("not signed");
    assert!(compute_typed_data_message_hash(&document.to_string(), &Felt::ZERO).is_err());
    assert!(encode(&document, &["root"]).is_err());
    assert!(encode(&document, &[]).is_err());

    // A name the two parsers read apart (#275), refused before decoding.
    for revision in ["0", "1"] {
        let mut document = fixture().documents.remove(revision).unwrap();
        document["types"]["Leaf"][0]["name"] = json!("who:x");
        for leg in document["message"]["legs"].as_array_mut().unwrap() {
            for leaf in leg["tree"].as_array_mut().unwrap() {
                let who = leaf.as_object_mut().unwrap().remove("who").unwrap();
                leaf["who:x"] = who;
            }
        }
        assert!(compute_typed_data_message_hash(&document.to_string(), &Felt::ZERO).is_err());
        assert!(encode(&document, &["root"]).is_err(), "revision {revision}");
    }
}

#[test]
fn refuses_paths_the_message_does_not_contain() {
    let document = fixture().documents.remove("1").unwrap();
    let generic = encode(&json!({}), &[]).unwrap_err().to_string();
    for path in [
        &["missing"][..],
        &["legs", "2"],
        &["legs", "01"],
        &["legs", "+1"],
        &["legs", "tree"],
        &["legs", "0", "tree", "3"],
        &["note", "0"],
        &["choice", "Skip"],
        &["choice", "Pay"],
        &["choice", "Pay", "2"],
        &["missing_xyz"],
    ] {
        let error = encode(&document, path).expect_err(&format!("{path:?}"));
        // One constant message: never the caller's path or the document's names.
        assert_eq!(error.to_string(), generic, "{path:?}");
    }
}

#[test]
fn ends_at_a_preset_but_never_steps_into_one() {
    // starknet.js 10.8.0: encodeValue(types, "u256", message.amount,
    // { parent: "Msg", key: "amount" }, "1").
    let document = json!({
        "types": {
            "StarknetDomain": [
                {"name": "name", "type": "shortstring"},
                {"name": "version", "type": "shortstring"},
                {"name": "chainId", "type": "shortstring"},
                {"name": "revision", "type": "shortstring"}
            ],
            "Msg": [{"name": "amount", "type": "u256"}, {"name": "note", "type": "felt"}]
        },
        "primaryType": "Msg",
        "domain": {"name": "Test", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
        "message": {"amount": {"low": "0x5", "high": "0x1"}, "note": "0x7"}
    });
    assert_eq!(
        encode(&document, &["amount"]).unwrap(),
        Felt::from_hex("0x4c2e0c9274e3e62c35d0a67e4c09d14fd78a6754acc72c0656b47441f992bc4")
            .unwrap()
    );
    assert!(encode(&document, &["amount", "low"]).is_err());
}

#[test]
fn accepts_the_legacy_four_field_domain() {
    let plain = fixture().documents.remove("0").unwrap();
    let mut legacy = plain.clone();
    legacy["types"]["StarkNetDomain"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "revision", "type": "felt"}));
    legacy["domain"]["revision"] = json!("0");
    assert!(compute_typed_data_message_hash(&legacy.to_string(), &Felt::ZERO).is_ok());
    // The domain never reaches a message value, so the felt is unchanged.
    assert_eq!(
        encode(&legacy, &["root"]).unwrap(),
        encode(&plain, &["root"]).unwrap()
    );
}

#[test]
fn refuses_paths_into_the_domain_type() {
    let mut document = fixture().documents.remove("1").unwrap();
    document["primaryType"] = json!("StarknetDomain");
    document["message"] = document["domain"].clone();
    // The document itself is accepted, so the refusal is the path's.
    assert!(compute_typed_data_message_hash(&document.to_string(), &Felt::ZERO).is_ok());
    assert!(encode(&document, &[]).is_err());
    assert!(encode(&document, &["name"]).is_err());
}

#[test]
fn follows_the_declared_domain_type() {
    let document = fixture().documents.remove("1").unwrap();
    let mut reordered = document.clone();
    reordered["types"]["StarknetDomain"]
        .as_array_mut()
        .unwrap()
        .reverse();
    // The declared order changes the domain hash but not any message value.
    assert_ne!(
        compute_typed_data_message_hash(&document.to_string(), &Felt::ZERO).unwrap(),
        compute_typed_data_message_hash(&reordered.to_string(), &Felt::ZERO).unwrap()
    );
    for path in [&[][..], &["root"], &["legs", "0"]] {
        assert_eq!(
            encode(&reordered, path).unwrap(),
            encode(&document, path).unwrap()
        );
    }

    // A domain type the message hash refuses is refused here too.
    let mut repeated = document;
    repeated["types"]["StarknetDomain"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "name", "type": "shortstring"}));
    assert!(compute_typed_data_message_hash(&repeated.to_string(), &Felt::ZERO).is_err());
    assert!(encode(&repeated, &["root"]).is_err());

    // So is a domain value the declared type leaves out, which only hashing
    // the domain catches.
    let mut undeclared = fixture().documents.remove("1").unwrap();
    undeclared["types"]["StarknetDomain"]
        .as_array_mut()
        .unwrap()
        .retain(|field| field["name"] != "version");
    assert!(compute_typed_data_message_hash(&undeclared.to_string(), &Felt::ZERO).is_err());
    assert!(encode(&undeclared, &["root"]).is_err());
}
