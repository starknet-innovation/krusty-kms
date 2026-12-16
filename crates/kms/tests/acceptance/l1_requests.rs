use super::support::vectors;
use krusty_kms::l1_transaction::{L1AccountDeclaration, L1ActionBody, L1_MAX_JSON_BYTES};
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
        let body = L1ActionBody::from_wallet_json(&input.to_string()).unwrap();
        assert_eq!(hex::encode(body.encode().unwrap()), vector.body);
        if let Some(address) = vector.address {
            let raw = input["declaration"].to_string();
            let declaration = L1AccountDeclaration::from_wallet_json(&raw).unwrap();
            assert_eq!(hex::encode(declaration.address()), address);
        }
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
        format!("{raw}[]"),
        " ".repeat(L1_MAX_JSON_BYTES + 1) + &raw,
    ] {
        assert_ne!(bad, raw);
        assert!(L1ActionBody::from_wallet_json(&bad).is_err());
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
        assert!(L1ActionBody::from_wallet_json(&input.to_string()).is_err());
    }
    let mut declaration = requests()["minimal"]["declaration"].clone();
    declaration["definition"]
        .as_object_mut()
        .unwrap()
        .remove("guardian");
    assert!(L1AccountDeclaration::from_wallet_json(&declaration.to_string()).is_err());
}
