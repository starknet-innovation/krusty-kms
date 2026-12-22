//! WASM bindings for QSB-HORS-v1 vault secrets (Quantum Safe Bitcoin).
//!
//! These are the only exports that touch QSB secret material, and none of them
//! returns the derivation key `K` or a complete secret set. The caller keeps
//! the disclosure journal: it records the digest from `qsbRevealDigest` as
//! `exposed` before it calls `revealQsbPreimages`.
//!
//! Numeric arguments arrive as `JsValue` and must be exact, non-negative
//! integers. wasm-bindgen's `u8`/`u16`/`u32` conversions wrap out-of-range
//! numbers (`256` becomes `0`, `2^32 + 7` becomes `7`), which would silently
//! select a different namespace, vault, or secret. Index lists must be plain
//! arrays: a `Uint16Array` has already wrapped its values in JS. Sizes are
//! checked before anything is copied out of JS: the transaction hex arrives as
//! a `JsString`, not a `&str`, so wasm-bindgen does not copy it into WASM
//! memory on entry, and its length is checked in JS before it is converted; an
//! index array is borrowed and its length checked before any element is read.
//!
//! The mnemonic and passphrase are decoded into wiped buffers. They come
//! from the wallet's secret store and BIP-39 sets no passphrase limit.
//! The caller retains its JS strings. See the [crate documentation][crate].

#[cfg(test)]
mod tests;

use crate::js_input::InputArray;
use crate::secret_input;
use js_sys::JsString;
use krusty_kms::qsb_hors::{
    QSB_MAX_TRANSACTION_SIZE, QSB_ROUND0_REVEALS, QSB_ROUND1_REVEALS, QSB_SECRETS_PER_ROUND,
    QSB_SECRET_LEN,
};
use krusty_kms::{QsbRevealIndices, QsbVault};
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// The public commitments of one vault and their root.
#[derive(Debug, Clone)]
#[wasm_bindgen(getter_with_clone)]
pub struct WasmQsbCommitments {
    /// The 150 round-0 commitments `c[v][0][i]`, in index order (40 lowercase hex chars each).
    #[wasm_bindgen(skip)]
    pub round0: Vec<String>,
    /// The 150 round-1 commitments `c[v][1][i]`, in index order (40 lowercase hex chars each).
    #[wasm_bindgen(skip)]
    pub round1: Vec<String>,
    /// The commitment root `R[v]` (64 lowercase hex chars).
    pub root: String,
}

/// Keep the writable JS properties. Only replace a round after validating
/// every commitment, so a failed read leaves the object unchanged.
fn commitment_round(value: &JsValue) -> Result<Vec<String>, JsValue> {
    let invalid = || js_error("Invalid QSB commitment round");
    let array = InputArray::new(value).ok_or_else(invalid)?;
    if array.len() as usize != QSB_SECRETS_PER_ROUND {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(QSB_SECRETS_PER_ROUND);
    for i in 0..array.len() {
        let text = array
            .get(i)
            .map_err(|_| invalid())?
            .dyn_into::<JsString>()
            .map_err(|_| invalid())?;
        if text.length() as usize != 2 * QSB_SECRET_LEN {
            return Err(invalid());
        }
        let text = String::from(text);
        if !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        out.push(text);
    }
    Ok(out)
}

#[wasm_bindgen]
impl WasmQsbCommitments {
    /// The 150 round-0 commitments in order, each 40 lowercase hex digits.
    #[wasm_bindgen(getter)]
    pub fn round0(&self) -> Vec<String> {
        self.round0.clone()
    }

    #[wasm_bindgen(setter)]
    pub fn set_round0(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "string[]")] value: JsValue,
    ) -> Result<(), JsValue> {
        self.round0 = commitment_round(&value)?;
        Ok(())
    }

    /// The 150 round-1 commitments in order, each 40 lowercase hex digits.
    #[wasm_bindgen(getter)]
    pub fn round1(&self) -> Vec<String> {
        self.round1.clone()
    }

    #[wasm_bindgen(setter)]
    pub fn set_round1(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "string[]")] value: JsValue,
    ) -> Result<(), JsValue> {
        self.round1 = commitment_round(&value)?;
        Ok(())
    }
}

/// The transaction binding of a disclosure request.
#[derive(Debug, Clone)]
#[wasm_bindgen(getter_with_clone)]
pub struct WasmQsbRevealDigest {
    /// `B = SHA256(T)` (64 lowercase hex chars).
    pub binding: String,
    /// `D = SHA256("QSB-HORS-v1/reveal" || I || B)` (64 lowercase hex chars).
    pub digest: String,
}

fn js_error(message: impl core::fmt::Display) -> JsValue {
    js_sys::Error::new(&message.to_string()).into()
}

fn exact<T: DeserializeOwned>(value: JsValue, label: &str) -> Result<T, JsValue> {
    crate::numeric_input::integer(value)
        .ok_or_else(|| js_error(format!("Invalid {label}: expected an integer in range")))
}

fn vault(net: JsValue, vault_index: JsValue) -> Result<QsbVault, JsValue> {
    let net = exact(net, "QSB namespace")?;
    let vault_index = exact(vault_index, "QSB vault index")?;
    QsbVault::new(net, vault_index).map_err(js_error)
}

fn reveal_indices(round0: JsValue, round1: JsValue) -> Result<QsbRevealIndices, JsValue> {
    let round0 = reveal_round(&round0, 0, QSB_ROUND0_REVEALS)?;
    let round1 = reveal_round(&round1, 1, QSB_ROUND1_REVEALS)?;
    QsbRevealIndices::new(&round0, &round1).map_err(js_error)
}

/// Read a plain JS array of exactly `expected` integers. The array is borrowed,
/// not copied, and its length is checked before any element is read.
fn reveal_round(value: &JsValue, round: u8, expected: usize) -> Result<Vec<u16>, JsValue> {
    let label = format!("QSB round {round} indices");
    let array = InputArray::new(value)
        .ok_or_else(|| js_error(format!("Invalid {label}: expected a plain array")))?;
    let len = array.len();
    if usize::try_from(len).ok() != Some(expected) {
        return Err(js_error(format!(
            "Invalid {label}: expected exactly {expected}, got {len}"
        )));
    }
    (0..len).map(|at| exact(array.get(at)?, &label)).collect()
}

/// Strict transaction hex: a JS string no longer than the largest valid `T`,
/// checked before it is copied into WASM, then lowercase, no prefix, and even
/// length.
fn transaction_bytes(transaction_hex: &JsString) -> Result<Vec<u8>, JsValue> {
    if !transaction_hex.is_string() {
        return Err(js_error("Invalid QSB transaction hex: expected a string"));
    }
    // UTF-16 code units, read in JS. Valid hex has one unit per character.
    let len = transaction_hex.length();
    let limit = 2 * QSB_MAX_TRANSACTION_SIZE;
    if usize::try_from(len).unwrap_or(usize::MAX) > limit {
        return Err(js_error(format!(
            "Invalid QSB transaction hex: {len} characters exceeds the {limit}-character limit"
        )));
    }
    let transaction_hex = String::from(transaction_hex);
    if transaction_hex
        .bytes()
        .any(|byte| byte.is_ascii_uppercase())
    {
        return Err(js_error("Invalid QSB transaction hex: expected lowercase"));
    }
    hex::decode(transaction_hex)
        .map_err(|error| js_error(format!("Invalid QSB transaction hex: {error}")))
}

/// Derive the 2 × 150 commitments and the root of a QSB vault.
///
/// `net` is `0` (Bitcoin mainnet) or `1` (shared test namespace) and
/// `vault_index` is below `2^31`; both are validated before the mnemonic is
/// read. Deriving commitments does not allocate the vault.
///
/// # Arguments
/// * `mnemonic` - BIP-39 mnemonic of the dedicated QSB phrase
/// * `net` - Derivation namespace
/// * `vault_index` - Vault index `v`
/// * `passphrase` - Optional BIP-39 passphrase
#[wasm_bindgen(js_name = "deriveQsbCommitments")]
pub fn derive_qsb_commitments(
    mnemonic: JsString,
    #[wasm_bindgen(unchecked_param_type = "number")] net: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] vault_index: JsValue,
    passphrase: Option<JsString>,
) -> Result<WasmQsbCommitments, JsValue> {
    let vault = vault(net, vault_index)?;
    let (mnemonic, passphrase) = secret_input::credentials(mnemonic, passphrase)?;
    let commitments = krusty_kms::derive_qsb_commitments(
        &mnemonic,
        vault,
        passphrase.as_deref().map(String::as_str),
    )
    .map_err(js_error)?;
    Ok(WasmQsbCommitments {
        round0: commitments.round0.iter().map(hex::encode).collect(),
        round1: commitments.round1.iter().map(hex::encode).collect(),
        root: hex::encode(commitments.root),
    })
}

/// Compute `B` and `D` for a disclosure request.
///
/// `transaction_hex` is the BIP's `T` as lowercase hex: the full legacy
/// serialization with every scriptSig empty and no witness. Krusty parses it
/// and refuses anything else; it never accepts a caller-supplied hash.
/// `round0` must hold 8 and `round1` 7 distinct indices below 150, in the
/// order the spend reveals them.
#[wasm_bindgen(js_name = "qsbRevealDigest")]
pub fn qsb_reveal_digest(
    #[wasm_bindgen(unchecked_param_type = "string")] transaction_hex: JsString,
    #[wasm_bindgen(unchecked_param_type = "number[]")] round0: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number[]")] round1: JsValue,
) -> Result<WasmQsbRevealDigest, JsValue> {
    let indices = reveal_indices(round0, round1)?;
    let transaction = transaction_bytes(&transaction_hex)?;
    let digest = krusty_kms::qsb_reveal_digest(&transaction, &indices).map_err(js_error)?;
    Ok(WasmQsbRevealDigest {
        binding: hex::encode(digest.binding),
        digest: hex::encode(digest.digest),
    })
}

/// Reveal the 15 preimages a disclosure request names.
///
/// Returns 15 lowercase hex strings: round 0's then round 1's, in the given
/// order. Every parameter is validated before the mnemonic is read.
///
/// # Security / threat model
///
/// Call only after durably recording this request as `exposed`. The returned
/// preimages are spending secrets. The Rust-side preimages and their hex
/// encoding are wiped before returning; the JS strings cannot be wiped.
#[wasm_bindgen(js_name = "revealQsbPreimages", unchecked_return_type = "string[]")]
pub fn reveal_qsb_preimages(
    mnemonic: JsString,
    #[wasm_bindgen(unchecked_param_type = "number")] net: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] vault_index: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number[]")] round0: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number[]")] round1: JsValue,
    passphrase: Option<JsString>,
) -> Result<js_sys::Array, JsValue> {
    let vault = vault(net, vault_index)?;
    let indices = reveal_indices(round0, round1)?;
    let (mnemonic, passphrase) = secret_input::credentials(mnemonic, passphrase)?;
    let preimages = krusty_kms::reveal_qsb_preimages(
        &mnemonic,
        vault,
        &indices,
        passphrase.as_deref().map(String::as_str),
    )
    .map_err(js_error)?;
    let revealed = js_sys::Array::new();
    let mut encoded = Zeroizing::new([0u8; 40]);
    for preimage in preimages.as_array() {
        hex::encode_to_slice(preimage, encoded.as_mut_slice()).map_err(js_error)?;
        let text = core::str::from_utf8(encoded.as_slice()).map_err(js_error)?;
        revealed.push(&JsValue::from_str(text));
    }
    Ok(revealed)
}
