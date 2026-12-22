//! WASM bindings for Starknet L1 keys, addresses and transaction
//! authorizations (see `krusty_kms::l1_account`).
//!
//! `scheme_tag` is the scheme's tag on the wire: `1` for SLH-DSA-SHA2-128s,
//! `2` for SLH-BLAKE2s-128s, `3` for SLH-BLAKE2s-128f, `4` for
//! SLH-DSA-SHA2-128f. Byte strings go out and come in as `0x` followed by
//! lowercase hex, the form the node's JSON-RPC API uses. A byte string's
//! length is checked in JS before it is copied into WASM (the four characters
//! that hold an authorization's tag excepted).
//!
//! The mnemonic and passphrase are taken as owned strings and wiped when the
//! call returns (see [`crate`] for what this does not cover). Numbers must be
//! exact integers in range: wasm-bindgen's own `u8`/`u32` conversions wrap.
//!
//! Signing is slow next to an elliptic-curve signature, and slowest under the
//! two 128s schemes: call it off the UI thread.

#[cfg(test)]
mod tests;

use crate::numeric_input;
use js_sys::JsString;
use krusty_kms::l1_account::{
    L1_ADDRESS_BYTES, L1_MAX_AUTHORIZATION_BYTES, L1_PUBLIC_KEY_BYTES, L1_TX_HASH_BYTES,
};
use krusty_kms::L1Scheme;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// The length of the text of `bytes` bytes: `0x` and two digits a byte.
const fn text_length(bytes: usize) -> u32 {
    2 + 2 * bytes as u32
}

fn unknown_tag(tag: u8) -> JsValue {
    JsValue::from_str(&format!("Unknown Starknet L1 scheme tag {tag}"))
}

fn scheme(value: JsValue) -> Result<L1Scheme, JsValue> {
    let tag = numeric_input::u8(value, "Starknet L1 scheme tag")?;
    L1Scheme::from_tag(tag).map_err(|_| unknown_tag(tag))
}

pub(super) fn to_text(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// The bytes `text` writes, or `None` unless it is `0x` followed by an even
/// number of lowercase hex digits.
pub(super) fn from_text(text: &str) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?;
    let lowercase = |digit: u8| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit);
    if !digits.bytes().all(lowercase) {
        return None;
    }
    hex::decode(digits).ok()
}

/// Exactly `L` bytes from a JS string. Its length is checked in JS before
/// the string is copied into WASM.
fn fixed<const L: usize>(value: &JsValue, label: &str) -> Result<[u8; L], JsValue> {
    let refused = |why: &str| JsValue::from_str(&format!("Invalid {label}: {why}"));
    let text = value
        .dyn_ref::<JsString>()
        .ok_or_else(|| refused("expected a string"))?;
    if text.length() != text_length(L) {
        return Err(refused(&format!("expected 0x and {} hex digits", 2 * L)));
    }
    from_text(&String::from(text))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| refused("expected 0x and lowercase hex digits"))
}

/// The public key of `scheme_tag` for account `account_index`, derived from
/// the mnemonic: 32 bytes, `PK.seed || PK.root`.
#[wasm_bindgen(js_name = "l1PublicKey")]
pub fn l1_public_key(
    mnemonic: String,
    #[wasm_bindgen(unchecked_param_type = "number")] scheme_tag: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
    passphrase: Option<String>,
) -> Result<String, JsValue> {
    let mnemonic = Zeroizing::new(mnemonic);
    let passphrase = passphrase.map(Zeroizing::new);
    let scheme = scheme(scheme_tag)?;
    let account_index = numeric_input::u32(account_index, "account index")?;
    let key = krusty_kms::l1_public_key(
        &mnemonic,
        passphrase.as_deref().map(String::as_str),
        scheme,
        account_index,
    )
    .map_err(|e| JsValue::from_str(&format!("Starknet L1 key derivation failed: {e}")))?;
    Ok(to_text(&key))
}

/// The address of the account `public_key` controls under the network's
/// default account definition. An address commits to its scheme. Takes no
/// secret.
///
/// Provisional: it tracks the network's reference implementation, and
/// changes if the network's address does.
#[wasm_bindgen(js_name = "l1Address")]
pub fn l1_address(
    #[wasm_bindgen(unchecked_param_type = "number")] scheme_tag: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] public_key: JsValue,
) -> Result<String, JsValue> {
    let scheme = scheme(scheme_tag)?;
    let public_key = fixed::<L1_PUBLIC_KEY_BYTES>(&public_key, "Starknet L1 public key")?;
    let address: [u8; L1_ADDRESS_BYTES] = krusty_kms::l1_address(scheme, &public_key);
    Ok(to_text(&address))
}

/// Authorizes the transaction with hash `tx_hash`: `tag || public_key ||
/// signature`, as the network reads it. Deterministic: the same key and hash
/// give the same bytes. The result is verified before it is returned.
///
/// The signature commits to `tx_hash` and to nothing else. It is valid
/// wherever that hash is, so on every Starknet L1 network unless the hash
/// itself commits to one. This module does not compute the hash: take it
/// from a computation of the transaction body that you trust, and show the
/// user that transaction, not the hash.
#[wasm_bindgen(js_name = "authorizeL1Transaction")]
pub fn authorize_l1_transaction(
    mnemonic: String,
    #[wasm_bindgen(unchecked_param_type = "number")] scheme_tag: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] tx_hash: JsValue,
    passphrase: Option<String>,
) -> Result<String, JsValue> {
    let mnemonic = Zeroizing::new(mnemonic);
    let passphrase = passphrase.map(Zeroizing::new);
    let scheme = scheme(scheme_tag)?;
    let account_index = numeric_input::u32(account_index, "account index")?;
    let tx_hash = fixed::<L1_TX_HASH_BYTES>(&tx_hash, "Starknet L1 transaction hash")?;
    let authorization = krusty_kms::l1_authorize_tx(
        &mnemonic,
        passphrase.as_deref().map(String::as_str),
        scheme,
        account_index,
        &tx_hash,
    )
    .map_err(|e| JsValue::from_str(&format!("Starknet L1 authorization failed: {e}")))?;
    Ok(to_text(&authorization))
}

/// Whether `authorization` is a well-formed authorization whose signature
/// verifies on `tx_hash` for the key it carries. `false` for an invalid
/// signature and for a malformed authorization whose tag is known or cannot
/// be read: not `0x` and lowercase hex, empty, or of the wrong length for its
/// tag.
///
/// Throws when this build cannot judge: the authorization is not a string,
/// or it starts with the tag of a scheme this build does not have (whatever
/// follows the tag, so a later scheme's authorization is never called
/// invalid). Also throws for a transaction hash that is not 32 bytes of hex,
/// and if the scheme's hash suite cannot be set up.
///
/// `true` says the key in the authorization signed this hash. It says
/// nothing about whose key that is: compare `l1Address` of the key with the
/// sender. The tag is the first byte (`text.slice(2, 4)`) and the key the
/// next 32 (`text.slice(4, 68)`).
#[wasm_bindgen(js_name = "verifyL1Authorization")]
pub fn verify_l1_authorization(
    #[wasm_bindgen(unchecked_param_type = "string")] authorization: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] tx_hash: JsValue,
) -> Result<bool, JsValue> {
    let tx_hash = fixed::<L1_TX_HASH_BYTES>(&tx_hash, "Starknet L1 transaction hash")?;
    let text = authorization
        .dyn_ref::<JsString>()
        .ok_or_else(|| JsValue::from_str("Invalid Starknet L1 authorization: expected a string"))?;
    // The tag first, from the four characters that hold it, whatever
    // follows: a tag this build does not have is "cannot judge", as in
    // `l1_verify_tx`, also when the rest is too long to copy in or is not hex.
    if let Some(&[tag]) = from_text(&String::from(text.slice(0, 4))).as_deref() {
        L1Scheme::from_tag(tag).map_err(|_| unknown_tag(tag))?;
    }
    if text.length() > text_length(L1_MAX_AUTHORIZATION_BYTES) {
        return Ok(false);
    }
    let Some(authorization) = from_text(&String::from(text)) else {
        return Ok(false);
    };
    krusty_kms::l1_verify_tx(&authorization, &tx_hash)
        .map_err(|e| JsValue::from_str(&format!("Starknet L1 verification failed: {e}")))
}
