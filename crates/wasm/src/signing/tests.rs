use super::*;
use starknet_types_core::felt::Felt;
use wasm_bindgen_test::*;

// A well-known test private key (not used for anything real).
const TEST_STARK_SK: &str = "0x1";
const TEST_STARK_HASH: &str = "0x2";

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

// ========================================================================
// Stark signing tests
// ========================================================================

#[wasm_bindgen_test]
fn test_stark_public_key_deterministic() {
    let pk1 = stark_public_key(TEST_STARK_SK.into()).unwrap();
    let pk2 = stark_public_key(TEST_STARK_SK.into()).unwrap();
    assert_eq!(pk1, pk2);
    assert!(pk1.starts_with("0x"));
}

#[wasm_bindgen_test]
fn test_sign_stark_hash_deterministic() {
    let sig1 = sign_stark_hash(TEST_STARK_SK.into(), TEST_STARK_HASH).unwrap();
    let sig2 = sign_stark_hash(TEST_STARK_SK.into(), TEST_STARK_HASH).unwrap();
    assert_eq!(sig1.r, sig2.r);
    assert_eq!(sig1.s, sig2.s);
    assert_eq!(sig1.public_key, sig2.public_key);
}

#[wasm_bindgen_test]
fn test_sign_stark_hash_public_key_matches() {
    let pk = stark_public_key(TEST_STARK_SK.into()).unwrap();
    let sig = sign_stark_hash(TEST_STARK_SK.into(), TEST_STARK_HASH).unwrap();
    assert_eq!(sig.public_key, pk);
}

#[wasm_bindgen_test]
fn test_stark_public_key_rejects_invalid_hex() {
    let err = stark_public_key("not-hex".into()).unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("Invalid private key"));
}

#[wasm_bindgen_test]
fn test_stark_public_key_rejects_zero_key() {
    // Zero is a felt-parsable key; the public-key computation must error
    // instead of panicking on the identity point.
    assert!(stark_public_key("0x0".into()).is_err());
    assert!(sign_stark_hash("0x0".into(), TEST_STARK_HASH).is_err());
}

#[wasm_bindgen_test]
fn test_stark_public_key_rejects_curve_order_key() {
    // Felt-valid but >= curve order n: must not silently reduce mod n.
    let order = "0x0800000000000010ffffffffffffffffb781126dcae7b2321e66a241adc64d2f";
    assert!(stark_public_key(order.into()).is_err());
    assert!(sign_stark_hash(order.into(), TEST_STARK_HASH).is_err());
}

#[wasm_bindgen_test]
fn test_sign_stark_hash_rejects_invalid_private_key() {
    let err = sign_stark_hash("not-hex".into(), TEST_STARK_HASH).unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("Invalid private key"));
}

#[wasm_bindgen_test]
fn test_sign_stark_hash_rejects_invalid_hash() {
    let err = sign_stark_hash(TEST_STARK_SK.into(), "zzz").unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("Invalid message hash"));
}

// ========================================================================
// Nostr signing tests
// ========================================================================

/// Derive a deterministic Nostr test key from the test mnemonic.
fn test_nostr_private_key() -> String {
    let mnemonic = "habit hope tip crystal because grunt nation idea electric witness alert like";
    let kp =
        crate::account::derive_nostr_keypair(mnemonic.into(), 0.into(), 0.into(), None).unwrap();
    // The keypair wipes its own copy on drop, so hand the test a clone.
    kp.private_key.clone()
}

#[wasm_bindgen_test]
fn test_nostr_public_key_deterministic() {
    let sk = test_nostr_private_key();
    let pk1 = nostr_public_key(sk.clone()).unwrap();
    let pk2 = nostr_public_key(sk.clone()).unwrap();
    assert_eq!(pk1, pk2);
    assert_eq!(pk1.len(), 64);
    assert!(!pk1.starts_with("0x"));
}

#[wasm_bindgen_test]
fn test_sign_nostr_event_id_deterministic() {
    let sk = test_nostr_private_key();
    // Fake 32-byte event id
    let event_id = "a".repeat(64);
    let sig1 = sign_nostr_event_id(sk.clone(), &event_id).unwrap();
    let sig2 = sign_nostr_event_id(sk.clone(), &event_id).unwrap();
    assert_eq!(sig1.public_key, sig2.public_key);
    assert_eq!(sig1.signature, sig2.signature);
}

#[wasm_bindgen_test]
fn test_sign_nostr_event_id_public_key_matches() {
    let sk = test_nostr_private_key();
    let pk = nostr_public_key(sk.clone()).unwrap();
    let event_id = "b".repeat(64);
    let sig = sign_nostr_event_id(sk.clone(), &event_id).unwrap();
    assert_eq!(sig.public_key, pk);
}

#[wasm_bindgen_test]
fn test_sign_nostr_message_deterministic() {
    let sk = test_nostr_private_key();
    let message = "deadbeef";
    let sig1 = sign_nostr_message(sk.clone(), message).unwrap();
    let sig2 = sign_nostr_message(sk.clone(), message).unwrap();
    assert_eq!(sig1.public_key, sig2.public_key);
    assert_eq!(sig1.signature, sig2.signature);
}

#[wasm_bindgen_test]
fn test_sign_nostr_message_with_0x_prefix() {
    let sk = test_nostr_private_key();
    let sig1 = sign_nostr_message(sk.clone(), "deadbeef").unwrap();
    let sig2 = sign_nostr_message(sk.clone(), "0xdeadbeef").unwrap();
    assert_eq!(sig1.signature, sig2.signature);
}

#[wasm_bindgen_test]
fn test_sign_nostr_message_matches_event_id_for_32_bytes() {
    let sk = test_nostr_private_key();
    let message = "00".repeat(32);
    let raw = sign_nostr_message(sk.clone(), &message).unwrap();
    let event = sign_nostr_event_id(sk, &message).unwrap();
    assert_eq!(raw.public_key, event.public_key);
    assert_eq!(raw.signature, event.signature);
}

#[wasm_bindgen_test]
fn test_nostr_public_key_rejects_invalid_hex() {
    let err = nostr_public_key("not-valid-hex".into()).unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("Invalid Nostr private key hex"));
}

#[wasm_bindgen_test]
fn test_nostr_public_key_rejects_0x_prefix() {
    // Valid 32 bytes but with 0x prefix
    let err = nostr_public_key(format!("0x{}", "aa".repeat(32))).unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("must not have 0x prefix"));
}

#[wasm_bindgen_test]
fn test_nostr_public_key_rejects_wrong_length() {
    let err = nostr_public_key("aabb".into()).unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("exactly 32 bytes"));
}

#[wasm_bindgen_test]
fn test_sign_nostr_event_id_rejects_wrong_length() {
    let sk = test_nostr_private_key();
    let err = sign_nostr_event_id(sk.clone(), "aabb").unwrap_err();
    let msg = js_error_message(err);
    assert!(msg.contains("exactly 32 bytes"));
}

#[wasm_bindgen_test]
fn test_nostr_signature_format() {
    let sk = test_nostr_private_key();
    let event_id = "c".repeat(64);
    let sig = sign_nostr_event_id(sk.clone(), &event_id).unwrap();
    // Public key: 64 hex chars, no 0x prefix
    assert_eq!(sig.public_key.len(), 64);
    assert!(!sig.public_key.starts_with("0x"));
    // Signature: 128 hex chars, no 0x prefix
    assert_eq!(sig.signature.len(), 128);
    assert!(!sig.signature.starts_with("0x"));
    // Both should be valid hex
    assert!(hex::decode(&sig.public_key).is_ok());
    assert!(hex::decode(&sig.signature).is_ok());
}

// ========================================================================
// Post-quantum account signing tests
// ========================================================================

const PQ_VECTORS: &str = include_str!("../../../kms/tests/fixtures/pq_account_vectors.json");

fn felt_strings(value: &serde_json::Value) -> Vec<String> {
    let felts = value.as_array().unwrap().iter();
    felts
        .map(|felt| format!("{:#x}", Felt::from_hex(felt.as_str().unwrap()).unwrap()))
        .collect()
}

fn js_strings(values: &[String]) -> JsValue {
    values
        .iter()
        .map(|value| JsValue::from_str(value))
        .collect::<js_sys::Array>()
        .into()
}

/// Every recorded vector, byte for byte: the WASM build (integer-emulated
/// floating point for Falcon) must sign exactly as the native one did.
#[wasm_bindgen_test]
fn test_pq_signers_match_the_kms_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(PQ_VECTORS).unwrap();
    for (scheme, group) in [(1, "slh_dsa_blake2s_128s"), (2, "falcon512")] {
        for vector in vectors[group].as_array().unwrap() {
            let mnemonic = vector["mnemonic"].as_str().unwrap();
            let passphrase = Some(vector["passphrase"].as_str().unwrap().to_string())
                .filter(|passphrase| !passphrase.is_empty());
            let index = JsValue::from(vector["account_index"].as_u64().unwrap() as u32);
            let hash = vector["hash"].as_str().unwrap();
            let key = pq_account::pq_public_key(
                mnemonic.into(),
                scheme.into(),
                index.clone(),
                passphrase.clone(),
            )
            .unwrap();
            let sig = pq_account::sign_pq_hash(
                mnemonic.into(),
                scheme.into(),
                index,
                hash.into(),
                passphrase,
            )
            .unwrap();
            assert_eq!(key, felt_strings(&vector["public_key"]));
            assert_eq!(sig, felt_strings(&vector["signature"]));
            let verified = pq_account::verify_pq_hash(
                scheme.into(),
                js_strings(&key),
                hash.into(),
                js_strings(&sig),
            );
            assert!(verified.unwrap());
        }
    }
}

#[wasm_bindgen_test]
fn test_pq_rejects_unknown_and_wrapping_scheme_ids() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    for scheme in [0.into(), 3.into(), 258.into(), JsValue::from_f64(1.5)] {
        let error = pq_account::pq_public_key(mnemonic.into(), scheme, 0.into(), None);
        assert!(js_error_message(error.unwrap_err()).contains("scheme"));
    }
    let index = JsValue::from_f64(4_294_967_296.0);
    assert!(pq_account::pq_public_key(mnemonic.into(), 1.into(), index, None).is_err());
}

#[wasm_bindgen_test]
fn test_pq_verify_refuses_malformed_inputs_as_false() {
    let key = vec!["0x1".to_string(); 2];
    let long = vec!["0x1".to_string(); 492];
    let verify = |key: &[String], sig: &[String]| {
        pq_account::verify_pq_hash(1.into(), js_strings(key), "0x1".into(), js_strings(sig))
    };
    assert!(!verify(&key, &long).unwrap());
    assert!(!verify(&key[..1], &long[..491]).unwrap());
    let mut wide = long[..491].to_vec();
    wide[0] = format!("0x{}", "0".repeat(80));
    assert!(!verify(&key, &wide).unwrap());
    wide[0] = "zz".to_string();
    assert!(!verify(&key, &wide).unwrap());
    let not_array =
        pq_account::verify_pq_hash(1.into(), "0x1".into(), "0x1".into(), js_strings(&key));
    assert!(not_array.is_err());
}

#[wasm_bindgen_test]
fn test_pq_refuses_an_over_long_or_non_string_message_hash() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let long = JsValue::from(format!("0x{}", "0".repeat(1_000_000)));
    let sign = pq_account::sign_pq_hash(mnemonic.into(), 1.into(), 0.into(), long.clone(), None);
    assert!(js_error_message(sign.unwrap_err()).contains("too long"));
    let key = vec!["0x1".to_string(); 2];
    let sig = vec!["0x1".to_string(); 491];
    let verify = pq_account::verify_pq_hash(1.into(), js_strings(&key), long, js_strings(&sig));
    assert!(js_error_message(verify.unwrap_err()).contains("too long"));
    let number = pq_account::verify_pq_hash(1.into(), js_strings(&key), 1.into(), js_strings(&sig));
    assert!(js_error_message(number.unwrap_err()).contains("expected a string"));
}
