//! String values that starknet.js 10.8.0 and the pinned encoder read apart.
//! JSON numbers are checked in `typed_data_guard.rs`, selectors in
//! `encode_primitive`.
//!
//! starknet.js reads a felt-like string with JavaScript's `BigInt` and falls
//! back to a short string only if that throws. Its short-string encoder writes
//! each character as unpadded hex and leaves line terminators unencoded. The
//! pinned encoder reads only plain decimal and `0x` hex as numbers, and encodes
//! text byte for byte. Where the two would differ, the value is refused.

use starknet_rust_core::types::typed_data::{CommonTypeReference, Revision, Value};
use std::borrow::Cow;

/// The value to hand the pinned encoder so it reads `value` as starknet.js
/// does, or `None` if no such value exists.
pub(super) fn as_starknet_js_reads<'a>(
    revision: Revision,
    type_ref: &CommonTypeReference<'_>,
    value: &'a Value,
) -> Option<Cow<'a, Value>> {
    let Value::String(text) = value else {
        return Some(Cow::Borrowed(value));
    };
    // Both read the empty string as zero.
    if text.is_empty() {
        return Some(Cow::Borrowed(value));
    }
    let reads_apart = match type_ref {
        CommonTypeReference::Felt | CommonTypeReference::ShortString => {
            has_unpadded_char(text) || (bigint_parses(text) && !is_plain_number(text))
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

/// starknet.js encodes a character below U+0010 as one hex digit, and leaves
/// `\n` and `\r` unencoded, so text holding one is hashed differently.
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
