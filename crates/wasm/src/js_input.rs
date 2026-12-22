//! Fallible reads of caller-supplied JS objects. Never format an exception
//! or invoke a conversion method on an untrusted value.

use js_sys::{Object, Reflect};
use starknet_types_core::felt::Felt;
use wasm_bindgen::prelude::*;

/// Both PSBT signers accept at most 4 MiB. Even an empty-script input
/// needs 41 transaction bytes and at least one byte for its PSBT map.
/// A valid selection of distinct indices therefore fits this ceiling.
pub(crate) const MAX_PSBT_INPUTS: u32 = 100_000;

#[wasm_bindgen]
extern "C" {
    /// Unlike a type check on a primitive, this can throw for a revoked proxy.
    #[wasm_bindgen(catch, js_namespace = Array, js_name = isArray)]
    pub(crate) fn is_array(value: &JsValue) -> Result<bool, JsValue>;
}

/// Read only own properties. Missing and unreadable are different outcomes.
/// This also keeps an inherited value from filling a hole in a list.
pub(crate) fn own(value: &JsValue, key: &JsValue) -> Result<Option<JsValue>, ()> {
    if !value.is_object() {
        return Err(());
    }
    let object: &Object = value.unchecked_ref();
    let descriptor = Reflect::get_own_property_descriptor(object, key).map_err(|_| ())?;
    let field = Reflect::get(value, key).map_err(|_| ())?;
    if !descriptor.is_undefined() {
        Ok(Some(field))
    } else if field.is_undefined() {
        Ok(None)
    } else {
        // Inherited and proxy-only values must not silently select a default.
        Err(())
    }
}

/// Validate before copying, read the length once and let each protocol check
/// its own count before reading any elements.
pub(crate) struct InputArray<'a> {
    value: &'a JsValue,
    len: u32,
}

impl<'a> InputArray<'a> {
    pub(crate) fn new(value: &'a JsValue) -> Option<Self> {
        if !is_array(value).ok()? {
            return None;
        }
        let length = Reflect::get(value, &"length".into()).ok()?;
        let len = crate::numeric_input::integer(length)?;
        Some(Self { value, len })
    }

    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    pub(crate) fn get(&self, index: u32) -> Result<JsValue, JsValue> {
        own(self.value, &index.into())
            .ok()
            .flatten()
            .ok_or_else(|| JsValue::from_str("Expected a readable array element"))
    }
}

/// Parse as we go. Do not allocate a JS-provided length up front or copy a
/// list of strings before parsing the first felt.
pub(crate) fn felts<E: Into<JsValue>>(
    value: &JsValue,
    parse: impl Fn(&str) -> Result<Felt, E>,
) -> Result<Vec<Felt>, JsValue> {
    let expected = || JsValue::from_str("Expected an array of felt strings");
    let array = InputArray::new(value).ok_or_else(expected)?;
    let mut out = Vec::new();
    for i in 0..array.len() {
        let text = array.get(i)?.as_string().ok_or_else(expected)?;
        out.push(parse(&text).map_err(Into::into)?);
    }
    Ok(out)
}
