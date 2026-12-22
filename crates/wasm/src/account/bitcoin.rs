//! WASM bindings for Bitcoin mainnet P2WPKH keys: BIP-84 derivation, PSBT
//! input signing, and BIP-322 simple message signatures.
//!
//! Private keys cross this boundary as 64 hex characters without a `0x`
//! prefix, the secp256k1 convention also used by the Nostr bindings. Rejected
//! inputs fail with a JS error and no output.
//!
//! Indices arrive as `JsValue` and must be exact integers: wasm-bindgen's own
//! `u32` parameters wrap out-of-range numbers (`2^32` becomes `0`), and a
//! `Uint32Array` wraps before Rust sees it, either of which would derive a
//! different key or sign a different input.
//!
//! Credentials use the [crate's guarded input path][crate].

use crate::error::from_sdk_result;
use crate::js_input::{InputArray, MAX_PSBT_INPUTS};
use crate::secret_input;
use js_sys::JsString;
use krusty_kms::Bip322Encoding;
use serde::{Deserialize, Serialize};
use std::fmt;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// BIP-84 mainnet P2WPKH keypair.
///
/// # Security / threat model
///
/// `private_key` is a plain hex string in the JS heap and cannot be reliably
/// wiped. The copy this object owns in WASM memory is zeroized when the
/// object is freed, as for [`crate::WasmKeypair`]. `Debug` redacts the
/// private key; default `Serialize` omits it.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[wasm_bindgen(getter_with_clone)]
pub struct WasmBitcoinP2wpkhKeypair {
    /// Private key as 64 hex chars (no 0x prefix). Treat as secret.
    #[serde(skip_serializing)]
    #[wasm_bindgen(skip)]
    pub private_key: String,
    /// Compressed SEC1 public key as 66 hex chars (no 0x prefix).
    #[zeroize(skip)]
    pub public_key: String,
    /// Lowercase `bc1q…` P2WPKH address.
    #[zeroize(skip)]
    pub address: String,
    /// Derivation path, e.g. `m/84'/0'/0'/0/0`.
    #[zeroize(skip)]
    pub path: String,
}

impl fmt::Debug for WasmBitcoinP2wpkhKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmBitcoinP2wpkhKeypair")
            .field("private_key", &"***")
            .field("public_key", &self.public_key)
            .field("address", &self.address)
            .field("path", &self.path)
            .finish()
    }
}

/// Derive the BIP-84 mainnet P2WPKH keypair at
/// `m/84'/0'/{account_index}'/{change}/{address_index}`.
///
/// # Security / threat model
///
/// Returns the private key as a hex string in the JS heap.
///
/// # Arguments
/// * `mnemonic` - BIP-39 mnemonic
/// * `account_index` - hardened account index, an integer below 2^31
/// * `change` - 0 for receiving, 1 for change
/// * `address_index` - address index, an integer below 2^31
/// * `passphrase` - Optional BIP-39 passphrase
#[wasm_bindgen(js_name = "deriveBitcoinP2wpkhKeypair")]
pub fn derive_bitcoin_p2wpkh_keypair(
    mnemonic: JsString,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] change: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] address_index: JsValue,
    passphrase: Option<JsString>,
) -> Result<WasmBitcoinP2wpkhKeypair, JsValue> {
    let account_index = exact_u32(account_index, "account index")?;
    let change = exact_u32(change, "change")?;
    let address_index = exact_u32(address_index, "address index")?;
    let (mnemonic, passphrase) = secret_input::credentials(mnemonic, passphrase)?;
    let keypair = from_sdk_result(krusty_kms::derive_bitcoin_p2wpkh_keypair(
        &mnemonic,
        account_index,
        change,
        address_index,
        passphrase.as_deref().map(String::as_str),
    ))
    .map_err(JsValue::from)?;

    Ok(WasmBitcoinP2wpkhKeypair {
        private_key: hex::encode(keypair.private_key),
        public_key: hex::encode(keypair.public_key),
        address: keypair.address.clone(),
        path: keypair.path.clone(),
    })
}

/// Add this key's SIGHASH_ALL partial signature to the listed inputs of a
/// base64 PSBT (version 0) and return the PSBT as base64. Signatures are
/// low-R and low-S, as Bitcoin Core signs: at most 71 bytes each.
///
/// Each listed input must be this key's P2WPKH coin, proven by a
/// `witness_utxo` that matches the spent output of its full
/// `non_witness_utxo`, and must not request a sighash type other than
/// SIGHASH_ALL. Every other input and field is returned byte-identical. The
/// PSBT is not finalized or broadcast.
///
/// # Arguments
/// * `private_key` - 64 hex chars (no 0x prefix), secp256k1 private key
/// * `psbt_base64` - the PSBT, standard base64 with padding
/// * `input_indices` - a plain array of input numbers to sign; non-empty,
///   distinct and in range (typed arrays are refused)
#[wasm_bindgen(js_name = "signBitcoinPsbtInputs")]
pub fn sign_bitcoin_psbt_inputs(
    private_key: JsString,
    psbt_base64: &str,
    #[wasm_bindgen(unchecked_param_type = "number[]")] input_indices: JsValue,
) -> Result<String, JsValue> {
    let input_indices = psbt_indices(&input_indices)?;
    let private_key = secret_input::text(private_key)?;
    let key = parse_private_key(&private_key)?;
    krusty_kms::sign_bitcoin_psbt_inputs(&key, psbt_base64, &input_indices)
        .map_err(|e| JsValue::from_str(&format!("Bitcoin PSBT signing failed: {e}")))
}

/// Sign a UTF-8 message with a BIP-322 "simple" signature for this key's
/// P2WPKH address.
///
/// Returns the `smp`-prefixed base64 witness that BIP-322 requires of
/// signers. Pass `legacy_unprefixed = true` only for a verifier that predates
/// the prefix (for example `bip322-js` 4.0.0); strict verifiers may reject the
/// unprefixed form.
///
/// # Arguments
/// * `private_key` - 64 hex chars (no 0x prefix), secp256k1 private key
/// * `address` - must be this key's mainnet P2WPKH address
/// * `message` - the message; signed as its UTF-8 bytes
/// * `legacy_unprefixed` - optional boolean, `false` when omitted
#[wasm_bindgen(js_name = "signBip322Simple")]
pub fn sign_bip322_simple(
    private_key: JsString,
    address: &str,
    message: &str,
    #[wasm_bindgen(unchecked_optional_param_type = "boolean")] legacy_unprefixed: JsValue,
) -> Result<String, JsValue> {
    let encoding = bip322_encoding(legacy_unprefixed)?;
    let private_key = secret_input::text(private_key)?;
    let key = parse_private_key(&private_key)?;
    krusty_kms::sign_bip322_simple(&key, address, message.as_bytes(), encoding)
        .map_err(|e| JsValue::from_str(&format!("BIP-322 signing failed: {e}")))
}

/// Read a JS number as an exact `u32`; fractions, negatives, NaN, values of
/// 2^32 or more, and non-numbers are refused instead of wrapped.
fn exact_u32(value: JsValue, label: &str) -> Result<u32, JsValue> {
    crate::numeric_input::integer(value).ok_or_else(|| {
        JsValue::from_str(&format!(
            "Invalid {label}: expected an integer from 0 to 4294967295"
        ))
    })
}

/// Check the PSBT selection size before any element reads or allocation
/// based on it. Reject typed arrays whose values could already have wrapped.
fn psbt_indices(value: &JsValue) -> Result<Vec<u32>, JsValue> {
    let array = InputArray::new(value).ok_or_else(|| {
        JsValue::from_str("Invalid PSBT input indices: expected an array of numbers")
    })?;
    if !(1..=MAX_PSBT_INPUTS).contains(&array.len()) {
        return Err(JsValue::from_str(
            "Invalid PSBT input indices: invalid array length",
        ));
    }
    let index = |i| {
        crate::numeric_input::integer(array.get(i)?).ok_or_else(|| {
            JsValue::from_str("Invalid PSBT input indices: expected integers from 0 to 4294967295")
        })
    };
    (0..array.len()).map(index).collect()
}

/// `undefined`, `null` or `false` select the prefixed form, `true` the
/// legacy one; anything else is refused rather than read as truthy.
fn bip322_encoding(legacy_unprefixed: JsValue) -> Result<Bip322Encoding, JsValue> {
    if legacy_unprefixed.is_undefined() || legacy_unprefixed.is_null() {
        return Ok(Bip322Encoding::Prefixed);
    }
    match legacy_unprefixed.as_bool() {
        Some(true) => Ok(Bip322Encoding::LegacyUnprefixed),
        Some(false) => Ok(Bip322Encoding::Prefixed),
        None => Err(JsValue::from_str(
            "Invalid legacy_unprefixed: expected a boolean",
        )),
    }
}

/// Decode exactly 64 hex chars into a zeroizing 32-byte key. The input is
/// never echoed in errors.
fn parse_private_key(private_key: &str) -> Result<Zeroizing<[u8; 32]>, JsValue> {
    let mut key = Zeroizing::new([0u8; 32]);
    if private_key.len() != 64 || hex::decode_to_slice(private_key, key.as_mut()).is_err() {
        return Err(JsValue::from_str(
            "Bitcoin private key must be exactly 64 hex chars (32 bytes, no 0x prefix)",
        ));
    }
    Ok(key)
}

#[cfg(test)]
mod tests;
