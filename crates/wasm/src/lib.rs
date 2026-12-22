//! WebAssembly bindings for the Tongo confidential transaction protocol.
//!
//! Provides JavaScript/TypeScript-accessible APIs for account management,
//! proof generation, and cryptographic operations.
//!
//! # Secret inputs
//!
//! Secret text crosses the boundary as a JS handle. Rust checks the type
//! and decodes into a single `Zeroizing` buffer. Parsed keys use `SecretFelt`
//! or wiped byte arrays. Keypair objects own their private keys until freed.
//! This does not erase strings or outputs held by JS, compiler temporaries
//! or copies in dependencies. See `docs/design/2026-12-22-wallet-bindings.md`.

#![forbid(unsafe_code)]
#![allow(clippy::new_without_default)]

pub mod account;
pub mod calldata;
pub mod discovery;
pub mod encryption;
pub mod error;
mod felt_input;
pub mod hashing;
mod js_input;
pub mod nostr_application_data;
mod numeric_input;
pub mod pqb;
pub mod proof;
pub mod qsb_hors;
mod secret_input;
pub mod signing;
pub mod strk20;
pub mod tx_hash;
pub mod types;
pub mod utils;

use js_sys::JsString;
use wasm_bindgen::prelude::*;

pub use account::{
    derive_keypair, derive_nostr_keypair, generate_mnemonic, get_nostr_coin_type,
    validate_mnemonic, WasmAccount,
};
pub use error::WasmError;
pub use proof::{
    generate_fund_proof, generate_ragequit_proof, generate_rollover_proof, generate_transfer_proof,
    generate_withdraw_proof, WasmFundParams, WasmFundProofResult, WasmRagequitParams,
    WasmRagequitProofResult, WasmRolloverParams, WasmRolloverProofResult, WasmTransferParams,
    WasmTransferProofResult, WasmWithdrawParams, WasmWithdrawProofResult,
};
pub use types::{
    WasmAccountState, WasmCiphertext, WasmKeypair, WasmNostrKeypair, WasmNostrPublicKey, WasmPoint,
    WasmPublicKey, WasmStarkXOnlyKeypair, WasmStarkXOnlyPublicKey, WasmTxType,
};

/// Initialize the WASM module.
#[wasm_bindgen(start)]
pub fn init() {}

/// Get the SDK version.
#[wasm_bindgen(js_name = "getVersion")]
pub fn get_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Get build information.
#[wasm_bindgen(js_name = "getBuildInfo")]
pub fn get_build_info() -> JsValue {
    use serde_json::json;

    let info = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "name": env!("CARGO_PKG_NAME"),
        "target": "wasm32-unknown-unknown",
        "features": {
            "console_error_panic_hook": false,
        }
    });

    serde_wasm_bindgen::to_value(&info).unwrap_or(JsValue::NULL)
}

/// Compute a Poseidon hash of the given inputs.
///
/// # Arguments
/// * `inputs` - Array of decimal or prefixed hexadecimal felt strings
///
/// # Returns
/// The hash as a hex string
#[wasm_bindgen(js_name = "poseidonHashMany")]
pub fn poseidon_hash(
    #[wasm_bindgen(unchecked_param_type = "string[]")] inputs: JsValue,
) -> Result<String, JsValue> {
    use krusty_kms_crypto::poseidon_hash_many;

    let felts = js_input::felts(&inputs, |s| {
        felt_input::parse_felt(s).map_err(|e| JsValue::from_str(&format!("Invalid input: {e}")))
    })?;

    let hash = poseidon_hash_many(&felts);
    Ok(format!("{:#x}", hash))
}

/// Compute Poseidon hash of exactly two field elements.
///
/// # Arguments
/// * `a` - First input (decimal or prefixed hexadecimal)
/// * `b` - Second input (decimal or prefixed hexadecimal)
///
/// # Returns
/// The Poseidon hash as a hex string
#[wasm_bindgen(js_name = "poseidonHash")]
pub fn poseidon_hash_two(a: &str, b: &str) -> Result<String, JsValue> {
    use krusty_kms_crypto::poseidon_hash_many;
    let a_felt = felt_input::parse_felt(a)
        .map_err(|e| JsValue::from_str(&format!("Invalid input a: {e}")))?;
    let b_felt = felt_input::parse_felt(b)
        .map_err(|e| JsValue::from_str(&format!("Invalid input b: {e}")))?;
    let hash = poseidon_hash_many(&[a_felt, b_felt]);
    Ok(format!("{:#x}", hash))
}

/// Multiply a point by a scalar.
///
/// # Arguments
/// * `scalar` - Scalar value (decimal or prefixed hexadecimal)
/// * `point_x` - Point X coordinate (decimal or prefixed hexadecimal)
/// * `point_y` - Point Y coordinate (decimal or prefixed hexadecimal)
///
/// # Returns
/// Resulting point as {x, y} object
#[wasm_bindgen(js_name = "scalarMul")]
pub fn scalar_mul(
    scalar: JsString,
    point_x: &str,
    point_y: &str,
) -> Result<types::WasmPoint, JsValue> {
    use krusty_kms_crypto::StarkCurve;
    use starknet_types_core::curve::ProjectivePoint;
    let s = secret_input::parse_secret_felt(&secret_input::text(scalar)?, "Invalid scalar")?;
    let px = felt_input::parse_felt(point_x)
        .map_err(|e| JsValue::from_str(&format!("Invalid point X: {e}")))?;
    let py = felt_input::parse_felt(point_y)
        .map_err(|e| JsValue::from_str(&format!("Invalid point Y: {e}")))?;

    let point = ProjectivePoint::from_affine(px, py)
        .map_err(|e| JsValue::from_str(&format!("Invalid point: {e:?}")))?;

    let result = StarkCurve::mul(s.expose_secret(), Some(&point));
    let affine = result
        .to_affine()
        .map_err(|_| JsValue::from_str("Result is point at infinity"))?;

    Ok(types::WasmPoint {
        x: format!("{:#x}", affine.x()),
        y: format!("{:#x}", affine.y()),
    })
}

/// Multiply the generator point by a scalar.
///
/// # Arguments
/// * `scalar` - Scalar value (decimal or prefixed hexadecimal)
///
/// # Returns
/// Resulting point as {x, y} object
#[wasm_bindgen(js_name = "scalarMulGenerator")]
pub fn scalar_mul_generator(scalar: JsString) -> Result<types::WasmPoint, JsValue> {
    use krusty_kms_crypto::StarkCurve;

    let s = secret_input::parse_secret_felt(&secret_input::text(scalar)?, "Invalid scalar")?;

    let result = StarkCurve::mul_generator(s.expose_secret());
    let affine = result
        .to_affine()
        .map_err(|_| JsValue::from_str("Result is point at infinity"))?;

    Ok(types::WasmPoint {
        x: format!("{:#x}", affine.x()),
        y: format!("{:#x}", affine.y()),
    })
}

/// Get the Stark curve generator point.
#[wasm_bindgen(js_name = "getGenerator")]
pub fn get_generator() -> types::WasmPoint {
    use krusty_kms_crypto::StarkCurve;

    let g = StarkCurve::generator();
    let affine = g.to_affine().expect("Generator is never at infinity");

    types::WasmPoint {
        x: format!("{:#x}", affine.x()),
        y: format!("{:#x}", affine.y()),
    }
}

/// Add two points on the Stark curve.
#[wasm_bindgen(js_name = "pointAdd")]
pub fn point_add(
    p1_x: &str,
    p1_y: &str,
    p2_x: &str,
    p2_y: &str,
) -> Result<types::WasmPoint, JsValue> {
    use starknet_types_core::curve::ProjectivePoint;
    let p1x = felt_input::parse_felt(p1_x)
        .map_err(|e| JsValue::from_str(&format!("Invalid P1 X: {e}")))?;
    let p1y = felt_input::parse_felt(p1_y)
        .map_err(|e| JsValue::from_str(&format!("Invalid P1 Y: {e}")))?;
    let p2x = felt_input::parse_felt(p2_x)
        .map_err(|e| JsValue::from_str(&format!("Invalid P2 X: {e}")))?;
    let p2y = felt_input::parse_felt(p2_y)
        .map_err(|e| JsValue::from_str(&format!("Invalid P2 Y: {e}")))?;

    let p1 = ProjectivePoint::from_affine(p1x, p1y)
        .map_err(|e| JsValue::from_str(&format!("Invalid P1: {e:?}")))?;
    let p2 = ProjectivePoint::from_affine(p2x, p2y)
        .map_err(|e| JsValue::from_str(&format!("Invalid P2: {e:?}")))?;

    let result = &p1 + &p2;
    let affine = result
        .to_affine()
        .map_err(|_| JsValue::from_str("Result is point at infinity"))?;

    Ok(types::WasmPoint {
        x: format!("{:#x}", affine.x()),
        y: format!("{:#x}", affine.y()),
    })
}

/// Generate a random field element.
#[wasm_bindgen(js_name = "randomFelt")]
pub fn random_felt() -> Result<String, JsValue> {
    use starknet_types_core::felt::Felt;

    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| JsValue::from_str(&format!("RNG failed: {e}")))?;
    let felt = Felt::from_bytes_be(&bytes);
    Ok(format!("{:#x}", felt))
}

// ============================================================================
// Serialization Utilities
// ============================================================================

/// Serialize a public key point to the standard hex format.
///
/// # Arguments
/// * `x` - X coordinate (decimal or prefixed hexadecimal)
/// * `y` - Y coordinate (decimal or prefixed hexadecimal)
///
/// # Returns
/// Concatenated "0x{x}{y}" format used by Tongo protocol
#[wasm_bindgen(js_name = "serializePublicKey")]
pub fn serialize_public_key(x: &str, y: &str) -> Result<String, JsValue> {
    use starknet_types_core::curve::ProjectivePoint;
    let x_felt = felt_input::parse_felt(x)
        .map_err(|e| JsValue::from_str(&format!("Invalid X coordinate: {e}")))?;
    let y_felt = felt_input::parse_felt(y)
        .map_err(|e| JsValue::from_str(&format!("Invalid Y coordinate: {e}")))?;
    ProjectivePoint::from_affine(x_felt, y_felt)
        .map_err(|_| JsValue::from_str("Invalid public key point"))?;

    Ok(krusty_kms_common::utils::serialize_public_key_hex(
        &x_felt, &y_felt,
    ))
}

/// Deserialize a public key from hex format to (x, y) coordinates.
///
/// # Arguments
/// * `hex` - Public key in "0x{x}{y}" format (128 hex chars after 0x)
///
/// # Returns
/// Object with x and y properties
#[wasm_bindgen(js_name = "deserializePublicKey")]
pub fn deserialize_public_key(hex: &str) -> Result<types::WasmPoint, JsValue> {
    use starknet_types_core::curve::ProjectivePoint;

    // Validated as 128 ASCII hex digits before it is split: the string is
    // untrusted and a panic here traps the module.
    let (x, y) = krusty_kms_common::utils::parse_prefixed_public_key_hex(hex.trim())
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    ProjectivePoint::from_affine(x, y)
        .map_err(|_| JsValue::from_str("Invalid public key point"))?;

    Ok(types::WasmPoint {
        x: format!("{:#x}", x),
        y: format!("{:#x}", y),
    })
}

#[cfg(test)]
fn test_strings<'a>(values: impl IntoIterator<Item = &'a str>) -> JsValue {
    values
        .into_iter()
        .map(JsValue::from_str)
        .collect::<js_sys::Array>()
        .into()
}

#[cfg(test)]
mod tests;
