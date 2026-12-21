//! Reads a JS value as plain JSON data, with nothing dropped on the way.
//!
//! `JSON.stringify` is not used: it turns `NaN` into `null` and leaves out a
//! function, a symbol, and every property that is not enumerable. Each of
//! those would make an optional field of a transaction read as absent, and
//! the signature cover a body the caller did not mean.
//!
//! Three things this cannot see. A `Proxy` answers for its target, so one
//! that hides a field is read without it. A property put on
//! `Object.prototype` itself is not an own property of anything: it is not
//! read. And a list with a hole and as many extra properties has the count
//! of a plain one: the hole is then read through the prototypes, where an
//! index put on `Array.prototype` or `Object.prototype` fills it. With
//! nothing there it reads `undefined` and the list is refused.

use js_sys::{Array, JsString, Object, Reflect};
use serde_json::{Map, Value};
use wasm_bindgen::prelude::*;

/// Levels of lists and objects, the value's own included; entries of one
/// list or object; UTF-16 units of one string or key; and values in all.
/// Each is above what any transaction body holds. Nothing over a bound is
/// copied into the module. A list is refused by its `length`; the keys of
/// an object, and of a proxy, are first listed by the engine, whatever
/// their number.
const MAX_DEPTH: u32 = 8;
const MAX_ITEMS: u32 = 64;
const MAX_STRING: u32 = 80;
pub(super) const MAX_VALUES: u32 = 512;

#[wasm_bindgen]
extern "C" {
    /// `Array.isArray`, which throws for a revoked proxy.
    #[wasm_bindgen(catch, js_namespace = Array, js_name = isArray)]
    fn is_array(value: &JsValue) -> Result<bool, JsValue>;
}

fn unreadable(_: JsValue) -> String {
    "a value that cannot be read".into()
}

/// A JS string of at most [`MAX_STRING`] units, copied only if it is one.
pub(super) fn short_string(value: &JsValue) -> Option<String> {
    let text = value.dyn_ref::<JsString>().filter(|_| value.is_string())?;
    (text.length() <= MAX_STRING).then(|| String::from(text))
}

/// The JSON value of `value`. Each property is read once, by its key or its
/// index, and `budget` counts down the values read.
///
/// Refused: a number that is not an integer JS holds exactly, `-0`, a `bigint`, a
/// function, a symbol, an `undefined` list item, anything over a bound
/// above, and a list or an object that is not a plain one: its prototype is
/// not this realm's `Array.prototype`, or `Object.prototype` or `null`, or it
/// has a symbol key, or a list has a hole or a property besides its items.
/// An `undefined` property of an object is an absent one.
pub(super) fn plain(value: &JsValue, depth: u32, budget: &mut u32) -> Result<Value, String> {
    *budget = budget
        .checked_sub(1)
        .ok_or("more values than any body holds")?;
    if value.is_null() {
        return Ok(Value::Null);
    }
    if let Some(flag) = value.as_bool() {
        return Ok(Value::Bool(flag));
    }
    if let Some(number) = value.as_f64() {
        let exact = number.fract() == 0.0 && number.abs() <= 9_007_199_254_740_991.0;
        let exact = exact && !(number == 0.0 && number.is_sign_negative());
        return if exact {
            Ok(Value::from(number as i64))
        } else {
            Err("a number that is not an exact integer".into())
        };
    }
    if value.is_string() {
        let text = short_string(value).ok_or("a string longer than any field")?;
        return Ok(Value::String(text));
    }
    let not_plain = "expected plain objects, lists, strings, integers, booleans and null";
    if !value.is_object() || value.is_function() {
        return Err(not_plain.into());
    }
    if depth >= MAX_DEPTH {
        return Err("objects nested deeper than any body".into());
    }
    let list = is_array(value).map_err(unreadable)?;
    let prototype: JsValue = Reflect::get_prototype_of(value).map_err(unreadable)?.into();
    let expected: JsValue = if list {
        Object::get_prototype_of(&Array::new()).into()
    } else {
        Object::get_prototype_of(&Object::new()).into()
    };
    if prototype != expected && (list || !prototype.is_null()) {
        return Err(not_plain.into());
    }
    let too_many = "a list or an object with more entries than any has";
    let given = if list {
        let length = Reflect::get(value, &"length".into()).map_err(unreadable)?;
        length
            .as_f64()
            .filter(|&length| length <= f64::from(MAX_ITEMS))
    } else {
        Some(0.0)
    };
    let given = given.ok_or(too_many)?;
    let keys = Reflect::own_keys(value).map_err(unreadable)?;
    if keys.length() > MAX_ITEMS + u32::from(list) {
        return Err(too_many.into());
    }
    if list {
        // A plain list's own keys are its indices and `length`.
        let length = keys.length().saturating_sub(1);
        if given != f64::from(length) {
            return Err("a list with a hole or a property besides its items".into());
        }
        let item = |index| {
            let item = Reflect::get_u32(value, index).map_err(unreadable)?;
            plain(&item, depth + 1, budget)
        };
        return (0..length).map(item).collect();
    }
    let mut fields = Map::new();
    for key in keys.iter() {
        let name = short_string(&key).ok_or("an object with a symbol key or an over-long one")?;
        let field = Reflect::get(value, &key).map_err(unreadable)?;
        if !field.is_undefined() {
            fields.insert(name, plain(&field, depth + 1, budget)?);
        }
    }
    Ok(Value::Object(fields))
}
