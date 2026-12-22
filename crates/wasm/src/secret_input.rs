//! Parsing of secret inputs into types that are wiped on drop.
//!
//! Keep JavaScript strings as handles through argument conversion. Construct
//! the only UTF-8 buffer inside its guard, before writing even the first byte.

mod encode;

#[cfg(test)]
mod tests;

use js_sys::JsString;
use krusty_kms_common::SecretFelt;
use wasm_bindgen::JsValue;
use zeroize::Zeroizing;

type Text = Zeroizing<String>;

/// A JsString parameter is an unchecked JS reference at runtime. Inspect its
/// primitive type before using any string methods. Never coerce an object.
pub(crate) fn text(value: JsString) -> Result<Text, JsValue> {
    if !value.is_string() {
        return Err(JsValue::from_str("Expected a string"));
    }
    // A BMP unit needs at most three UTF-8 bytes. A valid pair needs four
    // between them. Reserve once so no partially filled allocation is freed.
    let units = value.iter();
    let too_long = || JsValue::from_str("String too long");
    let capacity = units.len().checked_mul(3).ok_or_else(too_long)?;
    // For large messages avoid crossing the JS boundary for each code unit.
    if units.len() >= 256 {
        if let Some(text) = encode::bulk(&value, capacity)? {
            return Ok(text);
        }
    }
    let mut out = Zeroizing::new(String::new());
    out.try_reserve_exact(capacity).map_err(|_| too_long())?;
    for ch in char::decode_utf16(units) {
        // Replacement characters would silently change a derivation input.
        out.push(ch.map_err(|_| JsValue::from_str("Invalid UTF-16 string"))?);
    }
    Ok(out)
}

pub(crate) fn credentials(
    mnemonic: JsString,
    passphrase: Option<JsString>,
) -> Result<(Text, Option<Text>), JsValue> {
    if !mnemonic.is_string() {
        return Err(JsValue::from_str("Expected a mnemonic string"));
    }
    let passphrase = passphrase.map(text).transpose()?;
    Ok((text(mnemonic)?, passphrase))
}

/// Transfer the allocation directly into a keypair that implements `ZeroizeOnDrop`.
pub(crate) fn keypair_field(value: JsString) -> Result<String, JsValue> {
    Ok(core::mem::take(&mut *text(value)?))
}

/// Why a secret hex string was refused.
#[derive(Debug, PartialEq)]
pub(crate) enum SecretHexError {
    /// What `hex::decode` reports: an odd length or a non-hex character.
    Hex(hex::FromHexError),
    /// Valid hex that decodes to this many bytes instead of the expected count.
    Length(usize),
}

/// Decode exactly `N` bytes of hex into a buffer that is wiped on drop.
///
/// Refuses the same inputs, with the same errors in the same order, as
/// `hex::decode` followed by a length check, but never allocates:
/// `hex::decode` grows a `Vec` as it goes and frees each outgrown buffer
/// without wiping it.
pub(crate) fn decode_secret_hex<const N: usize>(
    hex_str: &str,
) -> Result<Zeroizing<[u8; N]>, SecretHexError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    match hex::decode_to_slice(hex_str, bytes.as_mut_slice()) {
        Ok(()) => Ok(bytes),
        // `decode_to_slice` checks the length before the characters;
        // `hex::decode` reports the first bad character instead.
        Err(hex::FromHexError::InvalidStringLength) => Err(
            match hex_str.bytes().position(|byte| !byte.is_ascii_hexdigit()) {
                Some(index) => SecretHexError::Hex(hex::FromHexError::InvalidHexCharacter {
                    c: char::from(hex_str.as_bytes()[index]),
                    index,
                }),
                None => SecretHexError::Length(hex_str.len() / 2),
            },
        ),
        Err(error) => Err(SecretHexError::Hex(error)),
    }
}

/// Parse a decimal or prefixed hexadecimal felt into a [`SecretFelt`].
///
/// A refusal is reported as `"{context}: {error}"`; the error never contains
/// the input.
pub(crate) fn parse_secret_felt(value: &str, context: &str) -> Result<SecretFelt, JsValue> {
    crate::felt_input::parse_felt(value)
        .map(SecretFelt::new)
        .map_err(|error| JsValue::from_str(&format!("{context}: {error}")))
}
