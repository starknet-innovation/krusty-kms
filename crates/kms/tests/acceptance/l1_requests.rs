use super::support::{definitions, vectors};
use krusty_kms::l1_devnet::{
    AccountDefinition, Action, ActionBody, DefinitionChange, L1_MAX_JSON_BYTES,
};
use serde_json::{json, Value};

fn requests() -> Value {
    serde_json::from_str(include_str!("../fixtures/l1_request_vectors.json")).unwrap()
}

#[test]
fn portable_wallet_inputs_reproduce_every_public_ledger_body() {
    let inputs = requests();
    assert_eq!(inputs.as_object().unwrap().len(), vectors().len());
    for vector in vectors() {
        let input = &inputs[&vector.name];
        let body = ActionBody::from_wallet_json(&input.to_string()).unwrap();
        assert_eq!(hex::encode(body.encode().unwrap()), vector.body);
    }
}

#[test]
fn transaction_input_rejects_ambiguity_and_precision_loss() {
    let raw = requests()["transfer"].to_string();
    for bad in [
        raw.replace("\"nonce\":\"0\"", "\"nonce\":\"0\",\"nonce\":\"1\""),
        raw.replace("\"nonce\":\"0\"", "\"nonce\":\"0\",\"extra\":0"),
        raw.replace("\"nonce\":\"0\"", "\"nonce\":0"),
        raw.replace("\"nonce\":\"0\"", "\"nonce\":\"00\""),
        raw.replace("\"nonce\":\"0\"", "\"nonce\":\"18446744073709551616\""),
        raw.replace("\"priority\":\"2\"", "\"priority\":\"+2\""),
        raw.replace("\"priority\":\"2\"", "\"priority\":\"2.0\""),
        raw.replace(
            "\"priority\":\"2\"",
            "\"priority\":\"340282366920938463463374607431768211456\"",
        ),
        raw.replace("0xe7", "0xE7"),
        raw.replace("0x", ""),
        raw.replace("\"owner\"", "\"Owner\""),
        raw.replace("\"owner\"", r#""\u006fwner""#),
        raw.replace("\"owner\"", r#"{"owner":null}"#),
        format!("{raw}[]"),
        " ".repeat(L1_MAX_JSON_BYTES + 1) + &raw,
    ] {
        assert_ne!(bad, raw);
        assert!(ActionBody::from_wallet_json(&bad).is_err());
    }
}

#[test]
fn field_presence_is_part_of_the_action() {
    let mut input = requests()["set"].clone();
    for invalid in [
        json!({"change_definition":{"key_hashes":null}}),
        json!({"change_definition":{"threshold":null}}),
        json!({"change_definition":{"watchtowers":null}}),
        json!({"change_definition":{"owner_delay_seconds":null}}),
        json!({"change_definition":{"owner_delay_seconds":-1}}),
        json!({"change_definition":{"owner_delay_seconds":1.5}}),
        json!({"change_definition":{"guardain":null}}),
        json!({"change_definition":{"guardian":"0x0"}}),
        json!({"change_definition":[]}),
        json!({"alert":1,"transfers":[]}),
        json!({"transfers":vec![requests()["transfer"]["action"]["transfers"][0].clone(); 17]}),
    ] {
        input["action"] = invalid;
        assert!(ActionBody::from_wallet_json(&input.to_string()).is_err());
    }
    for obsolete in [Value::Null, json!({})] {
        let mut request = requests()["transfer"].clone();
        request["declaration"] = obsolete;
        assert!(ActionBody::from_wallet_json(&request.to_string()).is_err());
    }
}

#[test]
fn every_partial_update_matches_building_the_result_directly() {
    let requests = requests();
    for vector in definitions() {
        let base = AccountDefinition::from_wallet_json(&vector.request.to_string()).unwrap();
        for name in ["set", "clear"] {
            let request = &requests[name];
            let fields = request["action"]["change_definition"].as_object().unwrap();
            assert_eq!(fields.len(), if name == "set" { 7 } else { 3 });
            for mask in 0..1_usize << fields.len() {
                let mut full = vector.request.clone();
                let mut partial = request.clone();
                let selected = &mut partial["action"]["change_definition"];
                for (i, (key, value)) in fields.iter().enumerate() {
                    if mask & (1 << i) == 0 {
                        selected.as_object_mut().unwrap().remove(key);
                    } else {
                        full[key] = value.clone();
                    }
                }
                let body = ActionBody::from_wallet_json(&partial.to_string()).unwrap();
                let Action::ChangeDefinition(change) = body.action else {
                    panic!("expected a configuration change")
                };
                let bytes = change.encode().unwrap();
                assert_eq!(DefinitionChange::decode(&bytes).unwrap(), change);
                let expected = AccountDefinition::from_wallet_json(&full.to_string());
                assert_eq!(
                    base.with_change(&change).ok(),
                    expected.ok(),
                    "{} {name} {mask:#09b}",
                    vector.name
                );
            }
        }
    }
}

#[test]
fn complete_definitions_require_all_seven_named_fields() {
    for vector in definitions() {
        let raw = &vector.request;
        let def = AccountDefinition::from_wallet_json(&raw.to_string()).unwrap();
        assert_eq!(hex::encode(def.encode()), vector.encoded);
        for name in raw.as_object().unwrap().keys() {
            let mut changed = raw.clone();
            changed.as_object_mut().unwrap().remove(name);
            assert!(
                AccountDefinition::from_wallet_json(&changed.to_string()).is_err(),
                "{name}"
            );
        }
        for extra in [
            json!({"definition":raw, "salt":raw["guardian"]}),
            json!([raw]),
        ] {
            assert!(AccountDefinition::from_wallet_json(&extra.to_string()).is_err());
        }
    }
}
