//! Bulk UTF-8 encoding for large inputs. The destination is a temporary
//! Uint8Array view of guarded WASM memory, valid only during the import.

use super::Text;
use js_sys::{JsString, Reflect};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
extern "C" {
    type TextEncoder;

    #[wasm_bindgen(catch, constructor)]
    fn new() -> Result<TextEncoder, JsValue>;

    #[wasm_bindgen(catch, method, structural, js_name = encodeInto)]
    fn encode_into(
        this: &TextEncoder,
        source: &JsString,
        destination: &mut [u8],
    ) -> Result<JsValue, JsValue>;
}

fn failed() -> JsValue {
    JsValue::from_str("Unable to encode text input")
}

/// Return `None` on older engines where the in-place operation is unavailable.
pub(super) fn bulk(source: &JsString, capacity: usize) -> Result<Option<Text>, JsValue> {
    let encoder = TextEncoder::new().map_err(|_| failed())?;
    if !Reflect::has(&encoder, &"encodeInto".into()).map_err(|_| failed())? {
        return Ok(None);
    }

    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(capacity).map_err(|_| failed())?;
    bytes.resize(capacity, 0);
    let result = encoder
        .encode_into(source, &mut bytes)
        .map_err(|_| failed())?;
    let count = |name: &str| {
        let value = Reflect::get(&result, &name.into()).map_err(|_| failed())?;
        crate::numeric_input::integer::<u32>(value).ok_or_else(failed)
    };
    let written = count("written")? as usize;
    if count("read")? != source.length() || written > capacity {
        return Err(failed());
    }
    bytes.truncate(written);
    let text = String::from_utf8(core::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|error| {
            drop(Zeroizing::new(error.into_bytes()));
            failed()
        })?;

    // TextEncoder substitutes U+FFFD for a lone surrogate. Check the original
    // only when that code point occurs. A literal U+FFFD is a valid input.
    if text.contains(char::REPLACEMENT_CHARACTER)
        && char::decode_utf16(source.iter()).any(|c| c.is_err())
    {
        return Err(JsValue::from_str("Invalid UTF-16 string"));
    }
    Ok(Some(text))
}
