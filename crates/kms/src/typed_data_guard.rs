//! Structural checks on typed-data JSON that run before it is decoded.

use super::super::RejectDuplicateKeys;
use serde::de::DeserializeSeed;
use serde_json::Value;
use std::collections::HashSet;

pub(super) fn reject_duplicate_json_keys(json: &str) -> serde_json::Result<()> {
    let mut deserializer = serde_json::Deserializer::from_str(json);
    RejectDuplicateKeys.deserialize(&mut deserializer)?;
    deserializer.end()
}

/// Whether every declared type names each of its members once.
///
/// A struct is encoded one declared field at a time, each value looked up by
/// name. A name declared twice would encode one value twice, and a message
/// could then carry a field that no declaration covers. Any other malformed
/// shape is left for the decoder to reject.
pub(super) fn member_names_are_unique(types: &Value) -> bool {
    let Some(types) = types.as_object() else {
        return true;
    };
    types.values().all(|members| {
        let mut names = HashSet::new();
        members
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|member| member.get("name").and_then(Value::as_str))
            .all(|name| names.insert(name))
    })
}
