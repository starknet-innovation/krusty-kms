//! WASM bindings for the Bramble post-quantum account signers.
//!
//! `scheme` is the account contract's scheme id: `1` for
//! SLH-DSA-BLAKE2s-128s, `2` for Falcon-512. Felts go out and come in as
//! `0x`-prefixed hex strings, in the exact layout the contract verifies
//! (see `krusty_kms::pq_account`); the account's `[version, scheme, ...]`
//! header is the caller's.
//!
//! The mnemonic and passphrase are taken as owned strings and wiped when the
//! call returns (see [`crate`] for what this does not cover). Numbers must be
//! exact integers in range: wasm-bindgen's own `u8`/`u32` conversions wrap.
//!
//! SLH-DSA signing takes a few seconds; call it off the UI thread.

use crate::felt_input::parse_felt;
use crate::numeric_input;
use js_sys::JsString;
use krusty_kms::pq_account::{
    FALCON_PUBLIC_KEY_FELTS, FALCON_SIGNATURE_FELTS, SLH_PUBLIC_KEY_FELTS, SLH_SIGNATURE_FELTS,
};
use krusty_kms::PqScheme;
use starknet_types_core::felt::Felt;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// Longest felt text read: `0x` and 64 hex digits, or 78 decimal digits.
/// Longer strings are refused before they are copied into WASM.
const MAX_FELT_TEXT: u32 = 78;

fn scheme(value: JsValue) -> Result<PqScheme, JsValue> {
    let id = numeric_input::u8(value, "post-quantum scheme id")?;
    PqScheme::from_id(id).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// The message hash as a felt. Its length is checked in JS before the string
/// is copied into WASM, as for the key and signature elements.
fn hash(value: &JsValue) -> Result<Felt, JsValue> {
    let text = value
        .dyn_ref::<JsString>()
        .ok_or_else(|| JsValue::from_str("Invalid message hash: expected a string"))?;
    if text.length() > MAX_FELT_TEXT {
        return Err(JsValue::from_str("Invalid message hash: too long"));
    }
    parse_felt(&String::from(text))
        .map_err(|e| JsValue::from_str(&format!("Invalid message hash: {e}")))
}

/// Exactly `expected` felts from a plain JS array of strings, or `Ok(None)`
/// for any other length, an over-long string or text that is not a felt. The
/// array is borrowed and its length and each string's length are checked in
/// JS before anything is copied. Only a value that is not an array of strings
/// is an error.
fn felt_array(value: &JsValue, expected: usize, label: &str) -> Result<Option<Vec<Felt>>, JsValue> {
    let array = value
        .dyn_ref::<js_sys::Array>()
        .ok_or_else(|| JsValue::from_str(&format!("Invalid {label}: expected an array")))?;
    if usize::try_from(array.length()).ok() != Some(expected) {
        return Ok(None);
    }
    let mut felts = Vec::with_capacity(expected);
    for item in array.iter() {
        let text = item.dyn_into::<JsString>().map_err(|_| {
            JsValue::from_str(&format!("Invalid {label}: expected an array of strings"))
        })?;
        if text.length() > MAX_FELT_TEXT {
            return Ok(None);
        }
        match parse_felt(&String::from(text)) {
            Ok(felt) => felts.push(felt),
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(felts))
}

fn hex_list(felts: &[Felt]) -> Vec<String> {
    felts.iter().map(|felt| format!("{felt:#x}")).collect()
}

/// The account contract's post-quantum public key for `scheme` and
/// `account_index`, derived from the mnemonic (never from the Stark key).
#[wasm_bindgen(js_name = "pqPublicKey")]
pub fn pq_public_key(
    mnemonic: String,
    #[wasm_bindgen(unchecked_param_type = "number")] scheme_id: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
    passphrase: Option<String>,
) -> Result<Vec<String>, JsValue> {
    let mnemonic = Zeroizing::new(mnemonic);
    let passphrase = passphrase.map(Zeroizing::new);
    let scheme = scheme(scheme_id)?;
    let account_index = numeric_input::u32(account_index, "account index")?;
    let key = krusty_kms::pq_public_key(
        &mnemonic,
        passphrase.as_deref().map(String::as_str),
        scheme,
        account_index,
    )
    .map_err(|e| JsValue::from_str(&format!("Post-quantum key derivation failed: {e}")))?;
    Ok(hex_list(&key))
}

/// Signs a Starknet hash with the account's post-quantum key. Deterministic:
/// the same key and hash always give the same felts.
#[wasm_bindgen(js_name = "signPqHash")]
pub fn sign_pq_hash(
    mnemonic: String,
    #[wasm_bindgen(unchecked_param_type = "number")] scheme_id: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] msg_hash: JsValue,
    passphrase: Option<String>,
) -> Result<Vec<String>, JsValue> {
    let mnemonic = Zeroizing::new(mnemonic);
    let passphrase = passphrase.map(Zeroizing::new);
    let scheme = scheme(scheme_id)?;
    let account_index = numeric_input::u32(account_index, "account index")?;
    let hash = hash(&msg_hash)?;
    let signature = krusty_kms::sign_pq_hash(
        &mnemonic,
        passphrase.as_deref().map(String::as_str),
        scheme,
        account_index,
        &hash,
    )
    .map_err(|e| JsValue::from_str(&format!("Post-quantum signing failed: {e}")))?;
    Ok(hex_list(&signature))
}

/// Verifies felts from `signPqHash` as the account contract does. `false` for
/// an invalid signature and for any malformed key or signature: a wrong
/// length, an over-long string or text that is not a felt. Throws only for an
/// unknown scheme id, a message hash that is not a felt string (or is
/// over-long), or a key or signature that is not an array of strings.
#[wasm_bindgen(js_name = "verifyPqHash")]
pub fn verify_pq_hash(
    #[wasm_bindgen(unchecked_param_type = "number")] scheme_id: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string[]")] public_key: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] msg_hash: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string[]")] signature: JsValue,
) -> Result<bool, JsValue> {
    let scheme = scheme(scheme_id)?;
    let hash = hash(&msg_hash)?;
    let (key_felts, signature_felts) = match scheme {
        PqScheme::SlhDsaBlake2s128s => (SLH_PUBLIC_KEY_FELTS, SLH_SIGNATURE_FELTS),
        PqScheme::Falcon512 => (FALCON_PUBLIC_KEY_FELTS, FALCON_SIGNATURE_FELTS),
    };
    let public_key = felt_array(&public_key, key_felts, "post-quantum public key")?;
    let signature = felt_array(&signature, signature_felts, "post-quantum signature")?;
    let (Some(public_key), Some(signature)) = (public_key, signature) else {
        return Ok(false);
    };
    krusty_kms::verify_pq_hash(scheme, &public_key, &hash, &signature)
        .map_err(|e| JsValue::from_str(&format!("Post-quantum verification failed: {e}")))
}
