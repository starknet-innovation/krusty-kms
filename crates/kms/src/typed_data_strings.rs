//! String values that starknet.js 10.8.0 and the pinned encoder read apart.
//! JSON numbers are checked in `typed_data_guard.rs`, selectors in
//! `encode_primitive`.
//!
//! starknet.js reads a felt-like string with JavaScript's `BigInt` and falls
//! back to a short string only if that throws. Its 10.x short-string encoder
//! writes each character as unpadded hex and leaves line terminators
//! unencoded; 11.x encodes text byte for byte. The pinned encoder reads only
//! plain decimal and `0x` hex as numbers, and encodes text byte for byte.
//! Where starknet.js 10.x or 11.x would read a value string differently, it
//! is refused.

use starknet_rust_core::types::typed_data::{CommonTypeReference, Revision, Value};
use starknet_types_core::felt::Felt;
use std::borrow::Cow;

/// The value to hand the pinned encoder so it reads `value` as starknet.js
/// does, or `None` if no such value exists.
pub(super) fn as_starknet_js_reads<'a>(
    revision: Revision,
    type_ref: &CommonTypeReference<'_>,
    value: &'a Value,
) -> Option<Cow<'a, Value>> {
    if let Value::Object(object) = value {
        // Preset members skip `encode_primitive`, so check them here.
        let ok = preset_members(type_ref).iter().all(|(name, member_type)| {
            object.fields.get(*name).is_none_or(|member| {
                as_starknet_js_reads(revision, member_type, member)
                    .is_some_and(|read| matches!(read, Cow::Borrowed(_)))
            })
        });
        return ok.then_some(Cow::Borrowed(value));
    }
    let Value::String(text) = value else {
        return Some(Cow::Borrowed(value));
    };
    // Both read the empty string as zero.
    if text.is_empty() {
        return Some(Cow::Borrowed(value));
    }
    let reads_apart = match type_ref {
        CommonTypeReference::Felt | CommonTypeReference::ShortString => {
            has_unpadded_char(text)
                || (bigint_parses(text) && !is_plain_number(text))
                || (is_plain_number(text) && !is_below_prime(text))
        }
        // Plain decimal or `0x` hex below P only.
        CommonTypeReference::ContractAddress | CommonTypeReference::ClassHash => {
            !(is_plain_number(text) && is_below_prime(text))
        }
        CommonTypeReference::Selector => {
            matches!(text.get(..2), Some("0x" | "0X"))
                && is_plain_number(text)
                && !is_below_prime(text)
        }
        // Revision 0 reads a string like a felt; the pinned encoder, as text.
        CommonTypeReference::String if revision == Revision::V0 => {
            has_unpadded_char(text) || bigint_parses(text)
        }
        CommonTypeReference::String => has_unpadded_char(text),
        // The pinned encoder also reads forms such as `0x+5`.
        CommonTypeReference::U128 | CommonTypeReference::Timestamp => !is_plain_number(text),
        _ => false,
    };
    if reads_apart {
        return None;
    }
    // The pinned encoder reads only the lowercase `0x` prefix as hex.
    match (type_ref, text.strip_prefix("0X")) {
        (CommonTypeReference::Felt | CommonTypeReference::ShortString, Some(hex))
            if is_plain_number(text) =>
        {
            Some(Cow::Owned(Value::String(format!("0x{hex}"))))
        }
        _ => Some(Cow::Borrowed(value)),
    }
}

/// Decimal digits, or `0x`/`0X` and hex digits: numbers both read alike, once
/// `0X` is written as `0x`.
fn is_plain_number(text: &str) -> bool {
    let (digits, radix) = match text.get(..2) {
        Some("0x" | "0X") => (&text[2..], 16),
        _ => (text, 10),
    };
    !digits.is_empty() && digits.chars().all(|c| c.is_digit(radix))
}

/// Whether a plain number is below the field prime P. The pinned encoder
/// reduces larger values modulo P; starknet.js does not. Parsing reduces, so
/// a value that does not print back as itself was at least P. Lengths are
/// checked first: P has 63 hex or 76 decimal digits, and longer input could
/// overflow the parser.
fn is_below_prime(text: &str) -> bool {
    let (digits, hex) = match text.get(..2) {
        Some("0x" | "0X") => (text[2..].to_ascii_lowercase(), true),
        _ => (text.to_owned(), false),
    };
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return true;
    }
    let printed = match hex {
        true if digits.len() <= 63 => Felt::from_hex(&format!("0x{digits}"))
            .ok()
            .map(|felt| format!("{felt:x}")),
        false if digits.len() <= 76 => Felt::from_dec_str(digits).ok().map(|felt| felt.to_string()),
        _ => None,
    };
    printed.is_some_and(|printed| printed == digits)
}

/// The members of a preset type, with their types.
fn preset_members(
    type_ref: &CommonTypeReference<'_>,
) -> &'static [(&'static str, CommonTypeReference<'static>)] {
    const U256: [(&str, CommonTypeReference<'static>); 2] = [
        ("low", CommonTypeReference::U128),
        ("high", CommonTypeReference::U128),
    ];
    match type_ref {
        CommonTypeReference::U256 => &U256,
        CommonTypeReference::TokenAmount => &[
            ("token_address", CommonTypeReference::ContractAddress),
            ("amount", CommonTypeReference::U256),
        ],
        CommonTypeReference::NftId => &[
            ("collection_address", CommonTypeReference::ContractAddress),
            ("token_id", CommonTypeReference::U256),
        ],
        _ => &[],
    }
}

/// Whether JavaScript's `BigInt(text)` returns a number. Trimming every
/// Unicode whitespace character, a superset of JavaScript's, can only make
/// this refuse more.
fn bigint_parses(text: &str) -> bool {
    let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    let (digits, radix) = match text.get(..2) {
        Some("0x" | "0X") => (&text[2..], 16),
        Some("0o" | "0O") => (&text[2..], 8),
        Some("0b" | "0B") => (&text[2..], 2),
        _ if text.is_empty() => return true,
        _ => (text.strip_prefix(['+', '-']).unwrap_or(text), 10),
    };
    !digits.is_empty() && digits.chars().all(|c| c.is_digit(radix))
}

/// starknet.js 10.x encodes a character below U+0010 as one hex digit, and
/// leaves `\n` and `\r` unencoded; 11.x encodes them byte for byte. Text
/// holding one hashes differently across the two, so it is refused.
fn has_unpadded_char(text: &str) -> bool {
    text.chars().any(|c| c < '\u{10}')
}

#[cfg(test)]
mod tests {
    use super::{bigint_parses, is_plain_number};

    #[test]
    fn bigint_grammar() {
        for text in ["", " ", "5", " 5\n", "+5", "-5", "0x5", "0X5", "0b1", "0O7"] {
            assert!(bigint_parses(text), "{text:?}");
        }
        for text in [
            "0x", "0b", "+", "0x+5", "+0x5", "1_0", "5n", "1e3", "0b2", "abc",
        ] {
            assert!(!bigint_parses(text), "{text:?}");
        }
        for text in ["5", "007", "0x5", "0XaB"] {
            assert!(is_plain_number(text), "{text:?}");
        }
        for text in ["", "0x", "+5", " 5", "0b1", "0x+5"] {
            assert!(!is_plain_number(text), "{text:?}");
        }
    }
}
