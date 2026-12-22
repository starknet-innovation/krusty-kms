use super::*;
use wasm_bindgen_test::*;

fn resource_bounds() -> JsValue {
    js_sys::JSON::parse(
        r#"{
        "l1_gas": {"max_amount":"0x186a0", "max_price_per_unit":"0x5af3107a4000"},
        "l2_gas": {"max_amount":"0x0", "max_price_per_unit":"0x0"},
        "l1_data_gas": {"max_amount":"0x0", "max_price_per_unit":"0x0"}
    }"#,
    )
    .unwrap()
}

#[wasm_bindgen_test]
fn test_parse_felts() {
    let inputs = crate::test_strings(["0x1", "0x2", "0x3"]);
    assert_eq!(parse_felts(&inputs).unwrap().len(), 3);
}

fn compute_v3(proof_facts: JsValue) -> String {
    compute_invoke_transaction_hash_v3(
        "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        crate::test_strings(["0x1", "0x2", "0x3"]),
        "0x534e5f5345504f4c4941",
        "0x7",
        "0x0",
        resource_bounds(),
        js_sys::Array::new().into(),
        0.into(),
        0.into(),
        js_sys::Array::new().into(),
        proof_facts,
    )
    .unwrap()
}

#[wasm_bindgen_test]
fn parse_felt_rejects_invalid_input() {
    assert!(parse_felt("not_hex").is_err());
    assert!(parse_felt("").is_err());
}

#[wasm_bindgen_test]
fn invoke_v3_uses_decimal_nonce_and_calldata() {
    let compute = |calldata: &str, nonce: &str| {
        compute_invoke_transaction_hash_v3(
            "0x1234",
            crate::test_strings([calldata]),
            "0x534e5f5345504f4c4941",
            nonce,
            "0",
            resource_bounds(),
            js_sys::Array::new().into(),
            0.into(),
            0.into(),
            js_sys::Array::new().into(),
            JsValue::UNDEFINED,
        )
        .unwrap()
    };
    assert_eq!(compute("1000", "10"), compute("0x3e8", "0xa"));
    assert_ne!(compute("1000", "10"), compute("0x1000", "0x10"));
}

#[wasm_bindgen_test]
fn typed_data_account_address_uses_decimal() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../kms/tests/fixtures/snip12_typed_data_vectors.json"
    ))
    .unwrap();
    let json = fixture["vectors"][0]["typed_data"].to_string();
    assert_eq!(
        compute_typed_data_message_hash(&json, "4660").unwrap(),
        compute_typed_data_message_hash(&json, "0x1234").unwrap()
    );
}

#[wasm_bindgen_test]
fn da_mode_from_u8_rejects_out_of_range() {
    assert!(da_mode_from_u8(2).is_err());
    assert!(da_mode_from_u8(255).is_err());
}

#[wasm_bindgen_test]
fn parse_tip_rejects_invalid_input() {
    assert!(parse_tip("not_a_number").is_err());
}

#[wasm_bindgen_test]
fn typed_data_binding_matches_official_vector() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../kms/tests/fixtures/snip12_typed_data_vectors.json"
    ))
    .unwrap();
    let vector = &fixture["vectors"][0];
    let account = vector["account_address"].as_str().unwrap();
    let expected = vector["expected_hash"].as_str().unwrap();

    let actual = compute_typed_data_message_hash(&vector["typed_data"].to_string(), account)
        .expect("official vector must hash through the WASM boundary");

    assert_eq!(
        parse_felt(&actual).unwrap(),
        Felt::from_hex(expected).unwrap()
    );
}

#[wasm_bindgen_test]
fn typed_data_binding_matches_starknet_js_vectors() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../kms/tests/fixtures/snip12_starknet_js_vectors.json"
    ))
    .unwrap();
    for vector in fixture["vectors"].as_array().unwrap() {
        let account = vector["account_address"].as_str().unwrap();
        let expected = Felt::from_hex(vector["expected_hash"].as_str().unwrap()).unwrap();
        let actual = compute_typed_data_message_hash(&vector["typed_data"].to_string(), account)
            .expect("starknet.js vector must hash through the WASM boundary");
        assert_eq!(parse_felt(&actual).unwrap(), expected, "{}", vector["name"]);
    }
}

#[wasm_bindgen_test]
fn invoke_v3_empty_proof_facts_match_omitted_proof_facts() {
    assert_eq!(
        compute_v3(JsValue::UNDEFINED),
        compute_v3(js_sys::Array::new().into())
    );
}

#[wasm_bindgen_test]
fn invoke_v3_proof_facts_match_starknet_js_10_0_2_vector() {
    let hash = compute_v3(crate::test_strings(["0x123", "0x456", "0x789"]));
    assert_eq!(
        hash,
        "0x15f5114c744e730be573a540456ad0a05d5f72964143b9839c57abc5ee7b31"
    );
}
