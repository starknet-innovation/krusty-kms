use super::*;
use sha2::{Digest as _, Sha256};
use wasm_bindgen_test::*;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const VECTORS: &str =
    include_str!("../../../../kms/tests/fixtures/l1_account_mnemonic_vectors.json");
const HASH: &str = "0x030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc";

fn message(error: JsValue) -> String {
    error.as_string().unwrap_or_default()
}

fn text(value: &serde_json::Value) -> String {
    format!("0x{}", value.as_str().unwrap())
}

/// Every recorded vector, byte for byte: the WASM build must derive and sign
/// exactly as the native one did, under each of the four schemes.
#[wasm_bindgen_test]
fn l1_keys_addresses_and_authorizations_match_the_kms_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 8);
    for vector in vectors {
        let tag = vector["tag"].as_u64().unwrap() as u32;
        let passphrase = vector["passphrase"]
            .as_str()
            .filter(|passphrase| !passphrase.is_empty())
            .map(js_sys::JsString::from);
        let index = JsValue::from(vector["account_index"].as_u64().unwrap() as u32);
        let hash = text(&vector["tx_hash"]);
        let key = l1_public_key(
            MNEMONIC.into(),
            tag.into(),
            index.clone(),
            passphrase.clone(),
        )
        .unwrap();
        assert_eq!(key, text(&vector["public_key"]), "tag {tag}");
        let address = l1_address(tag.into(), key.as_str().into()).unwrap();
        assert_eq!(address, text(&vector["address"]), "tag {tag}");
        let authorization = authorize_l1_transaction(
            MNEMONIC.into(),
            tag.into(),
            index,
            hash.as_str().into(),
            passphrase,
        )
        .unwrap();
        let bytes = from_text(&authorization).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            vector["authorization_sha256"].as_str().unwrap(),
            "tag {tag}"
        );
        // The authorization carries its tag and key, then the signature.
        assert_eq!(bytes[0], tag as u8);
        assert_eq!(to_text(&bytes[1..33]), key);
        let verified = verify_l1_authorization(authorization.as_str().into(), hash.as_str().into());
        assert!(verified.unwrap(), "tag {tag}");
    }
}

#[wasm_bindgen_test]
fn l1_refuses_unknown_and_wrapping_scheme_tags_and_indices() {
    for tag in [0.into(), 5.into(), 257.into(), JsValue::from_f64(1.5)] {
        assert!(l1_public_key(MNEMONIC.into(), tag, 0.into(), None).is_err());
    }
    let key = l1_public_key(MNEMONIC.into(), 3.into(), 0.into(), None).unwrap();
    assert!(l1_address(0.into(), key.as_str().into()).is_err());
    // 2^31 is not an account index, and 2^32 must not wrap to account 0.
    for index in [
        JsValue::from_f64(2_147_483_648.0),
        JsValue::from_f64(4_294_967_296.0),
    ] {
        assert!(l1_public_key(MNEMONIC.into(), 3.into(), index, None).is_err());
    }
    let error = l1_public_key("not a mnemonic".into(), 3.into(), 0.into(), None).unwrap_err();
    assert!(message(error).starts_with("Starknet L1 key derivation failed"));
    let error = l1_public_key(MNEMONIC.into(), 9.into(), 0.into(), None).unwrap_err();
    assert_eq!(message(error), "Unknown Starknet L1 scheme tag 9");
    // Signing refuses the same tags, indices and mnemonics.
    let sign = |mnemonic: &str, tag: u32, index: f64| {
        authorize_l1_transaction(mnemonic.into(), tag.into(), index.into(), HASH.into(), None)
    };
    assert!(sign(MNEMONIC, 0, 0.0).is_err());
    assert!(sign(MNEMONIC, 257, 0.0).is_err());
    assert!(sign(MNEMONIC, 3, 2_147_483_648.0).is_err());
    let error = sign("not a mnemonic", 3, 0.0).unwrap_err();
    assert!(message(error).starts_with("Starknet L1 authorization failed"));
}

#[wasm_bindgen_test]
fn l1_refuses_keys_and_hashes_that_are_not_32_bytes_of_lowercase_hex() {
    let digits = &HASH[2..];
    let refused = [
        JsValue::from(1),
        JsValue::NULL,
        digits.into(),
        format!("0x{}", &digits[2..]).into(),
        format!("0x{digits}00").into(),
        format!("0x{}", digits.to_uppercase()).into(),
        format!("0X{digits}").into(),
        format!("0x{}zz", &digits[2..]).into(),
        // 64 characters after the prefix, one of them of two bytes.
        format!("0x{}\u{e9}", &digits[1..]).into(),
    ];
    for value in refused {
        let error = l1_address(3.into(), value.clone()).unwrap_err();
        assert!(message(error).starts_with("Invalid Starknet L1 public key"));
        let error =
            authorize_l1_transaction(MNEMONIC.into(), 3.into(), 0.into(), value.clone(), None);
        assert!(message(error.unwrap_err()).starts_with("Invalid Starknet L1 transaction hash"));
        let error = verify_l1_authorization("0x03".into(), value).unwrap_err();
        assert!(message(error).starts_with("Invalid Starknet L1 transaction hash"));
    }
}

#[wasm_bindgen_test]
fn l1_verify_refuses_malformed_authorizations_as_false() {
    let authorization =
        authorize_l1_transaction(MNEMONIC.into(), 3.into(), 0.into(), HASH.into(), None).unwrap();
    let verify = |authorization: &str, hash: &str| {
        verify_l1_authorization(authorization.into(), hash.into())
    };
    assert!(verify(&authorization, HASH).unwrap());
    // Another hash, and one flipped digit of the signature.
    let other_hash = format!("0x{}", "11".repeat(32));
    assert!(!verify(&authorization, &other_hash).unwrap());
    let last = if authorization.ends_with('0') {
        "1"
    } else {
        "0"
    };
    let flipped = format!("{}{last}", &authorization[..authorization.len() - 1]);
    assert!(!verify(&flipped, HASH).unwrap());
    // Malformed, under a known tag or with none that can be read: empty, a tag alone, short, long, an odd
    // number of digits, not hex, upper case, no prefix, and longer than any
    // authorization.
    let digits = &authorization[2..];
    let short_scheme =
        authorize_l1_transaction(MNEMONIC.into(), 1.into(), 0.into(), HASH.into(), None).unwrap();
    assert!(short_scheme.len() < authorization.len());
    let malformed = [
        String::new(),
        "0x".to_string(),
        "0x0".to_string(),
        "0x03".to_string(),
        "0x03zz".to_string(),
        authorization[..authorization.len() - 2].to_string(),
        // One byte too many for its tag, and still shorter than the longest.
        format!("{short_scheme}00"),
        format!("{authorization}00"),
        authorization[..authorization.len() - 1].to_string(),
        format!("{}zz", &authorization[..authorization.len() - 2]),
        format!("0x{}", digits.to_uppercase()),
        digits.to_string(),
        format!("0x03{}", "00".repeat(L1_MAX_AUTHORIZATION_BYTES)),
        // Over-long, with a head that is no tag at all.
        format!("zz{}", "00".repeat(L1_MAX_AUTHORIZATION_BYTES + 1)),
        format!("0xzz{}", "00".repeat(L1_MAX_AUTHORIZATION_BYTES)),
    ];
    for authorization in malformed {
        assert!(!verify(&authorization, HASH).unwrap());
    }
    // Not a string, and a tag no scheme has: errors, not `false`, whatever
    // the length. A longer scheme added later is never called invalid.
    assert!(verify_l1_authorization(JsValue::from(3), HASH.into()).is_err());
    for bytes in [0, digits.len() / 2 - 1, L1_MAX_AUTHORIZATION_BYTES, 100_000] {
        let unknown_tag = format!("0x09{}", "00".repeat(bytes));
        let error = verify(&unknown_tag, HASH).unwrap_err();
        assert_eq!(
            message(error),
            "Unknown Starknet L1 scheme tag 9",
            "{bytes}"
        );
    }
    // Also when what follows the unknown tag is not hex, or half a byte.
    assert!(verify("0x00", HASH).is_err());
    for unknown_tag in ["0x09zz", "0x090"] {
        let error = verify(unknown_tag, HASH).unwrap_err();
        assert_eq!(message(error), "Unknown Starknet L1 scheme tag 9");
    }
}
