use super::*;
use wasm_bindgen_test::*;

fn js_error_message(error: JsValue) -> String {
    error
        .as_string()
        .or_else(|| {
            js_sys::Reflect::get(&error, &JsValue::from_str("message"))
                .ok()
                .and_then(|value| value.as_string())
        })
        .unwrap_or_default()
}

#[wasm_bindgen_test]
fn test_version() {
    let version = get_version();
    assert!(!version.is_empty());
}

#[wasm_bindgen_test]
fn test_poseidon_hash() {
    let inputs = crate::test_strings(["0x1", "0x2"]);
    let result = poseidon_hash(inputs);
    assert!(result.is_ok());
    let hash = result.unwrap();
    assert!(hash.starts_with("0x"));
}

#[wasm_bindgen_test]
fn test_generator() {
    let g = get_generator();
    assert!(g.x.starts_with("0x"));
    assert!(g.y.starts_with("0x"));
}

#[wasm_bindgen_test]
fn test_scalar_mul_generator() {
    let result = scalar_mul_generator("0x1".into());
    assert!(result.is_ok());
    let point = result.unwrap();
    // g^1 should equal g
    let g = get_generator();
    assert_eq!(point.x, g.x);
    assert_eq!(point.y, g.y);
}

#[wasm_bindgen_test]
fn test_point_add() {
    let g = get_generator();
    let result = point_add(&g.x, &g.y, &g.x, &g.y);
    assert!(result.is_ok());
    // g + g should equal 2g
    let two_g = scalar_mul_generator("0x2".into()).unwrap();
    let added = result.unwrap();
    assert_eq!(added.x, two_g.x);
    assert_eq!(added.y, two_g.y);
}

#[wasm_bindgen_test]
fn test_random_felt() {
    let r1 = random_felt().unwrap();
    let r2 = random_felt().unwrap();
    assert!(r1.starts_with("0x"));
    assert!(r2.starts_with("0x"));
    // Should be different (with overwhelming probability)
    assert_ne!(r1, r2);
}

#[wasm_bindgen_test]
fn test_serialize_deserialize_public_key() {
    let g = get_generator();
    let serialized = serialize_public_key(&g.x, &g.y).unwrap();
    let deserialized = deserialize_public_key(&serialized).unwrap();
    assert_eq!(deserialized.x, g.x);
    assert_eq!(deserialized.y, g.y);
}

#[wasm_bindgen_test]
fn test_serialize_public_key_rejects_invalid_hex() {
    let error = serialize_public_key("not-hex", "0x2").unwrap_err();
    let message = js_error_message(error);
    assert!(message.starts_with("Invalid X coordinate:"));
    assert!(message.contains("expected decimal digits or a 0x-prefixed hex felt"));
}

#[wasm_bindgen_test]
fn test_deserialize_public_key_rejects_off_curve_points() {
    let invalid = format!("0x{:064x}{:064x}", 1u64, 1u64);
    let error = deserialize_public_key(&invalid).unwrap_err();
    assert_eq!(js_error_message(error), "Invalid public key point");
}
