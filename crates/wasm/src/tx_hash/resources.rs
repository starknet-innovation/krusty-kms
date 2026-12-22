//! Read the five supported property names and their aliases directly.
//! A failure to read the optional data gas must never select the default.

use crate::js_input::{is_array, own};
use krusty_kms::tx_hash::ResourceBounds;
use wasm_bindgen::JsValue;

fn invalid() -> JsValue {
    JsValue::from_str("Invalid resource bounds: expected readable gas limits")
}

fn object(value: &JsValue) -> Result<(), JsValue> {
    if !value.is_object() || is_array(value).map_err(|_| invalid())? {
        return Err(invalid());
    }
    Ok(())
}

fn field(value: &JsValue, snake: &str, camel: &str) -> Result<Option<JsValue>, JsValue> {
    let read = |key: &str| own(value, &key.into()).map_err(|_| invalid());
    match (read(snake)?, read(camel)?) {
        (Some(_), Some(_)) => Err(invalid()),
        (left, right) => Ok(left.or(right)),
    }
}

fn bound(value: &JsValue) -> Result<ResourceBounds, JsValue> {
    object(value)?;
    let text = |snake, camel| {
        field(value, snake, camel)?
            .and_then(|v| v.as_string())
            .ok_or_else(invalid)
    };
    parse(
        &text("max_amount", "maxAmount")?,
        &text("max_price_per_unit", "maxPricePerUnit")?,
    )
}

pub(super) fn parse(amount: &str, price: &str) -> Result<ResourceBounds, JsValue> {
    let max_amount = amount
        .parse()
        .or_else(|_| u64::from_str_radix(amount.trim_start_matches("0x"), 16))
        .map_err(|e| JsValue::from_str(&format!("Invalid max_amount: {e}")))?;
    let max_price_per_unit = price
        .parse()
        .or_else(|_| u128::from_str_radix(price.trim_start_matches("0x"), 16))
        .map_err(|e| JsValue::from_str(&format!("Invalid max_price_per_unit: {e}")))?;
    Ok(ResourceBounds {
        max_amount,
        max_price_per_unit,
    })
}

pub(super) fn read(value: &JsValue) -> Result<[ResourceBounds; 3], JsValue> {
    object(value)?;
    let l1 = bound(&field(value, "l1_gas", "l1Gas")?.ok_or_else(invalid)?)?;
    let l2 = bound(&field(value, "l2_gas", "l2Gas")?.ok_or_else(invalid)?)?;
    let data = match field(value, "l1_data_gas", "l1DataGas")? {
        Some(v) if !v.is_null() && !v.is_undefined() => bound(&v)?,
        _ => ResourceBounds::zero(),
    };
    Ok([l1, l2, data])
}
