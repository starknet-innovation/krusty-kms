//! Structural checks on typed-data documents, before and after decoding.

use super::super::{CanonicalTypedDataEnvelope, RejectDuplicateKeys};
use serde::de::DeserializeSeed;
use serde_json::Value;
use starknet_rust_core::types::typed_data::{TypeDefinition, Types};
use std::collections::HashSet;

fn reject_duplicate_json_keys(json: &str) -> serde_json::Result<()> {
    let mut deserializer = serde_json::Deserializer::from_str(json);
    RejectDuplicateKeys.deserialize(&mut deserializer)?;
    deserializer.end()
}

/// Most `types` entries a document may declare (hardening). Real documents
/// declare a handful.
const MAX_DECLARED_TYPES: usize = 128;

/// Parse the document, accepting only its canonical JSON shape, and list the
/// names under which it declares its non-empty types.
///
/// The envelope, the domain and each declared member are structs to the
/// decoders, which would also read them from a JSON array of their fields in
/// declaration order. Only the object form is canonical, so anything else is
/// rejected here. A root that is not an object has no `types` entry.
pub(super) fn decode_envelope(json: &str) -> Option<(CanonicalTypedDataEnvelope, Vec<String>)> {
    reject_duplicate_json_keys(json).ok()?;
    let document: Value = serde_json::from_str(json).ok()?;
    let types = document.get("types")?.as_object()?;
    if types.len() > MAX_DECLARED_TYPES {
        return None;
    }
    // An empty struct has no members to check, and decoding drops it.
    let type_names = types
        .iter()
        .filter(|(_, members)| members.as_array().is_none_or(|members| !members.is_empty()))
        .map(|(name, _)| name.clone())
        .collect();
    let members_are_objects = types.values().all(|members| {
        members
            .as_array()
            .is_some_and(|members| members.iter().all(Value::is_object))
    });
    if !(document.get("domain")?.is_object() && members_are_objects && numbers_are_exact(&document))
    {
        return None;
    }
    Some((serde_json::from_value(document).ok()?, type_names))
}

/// Whether every JSON number is an integer JavaScript holds exactly. starknet.js
/// reads the document through `JSON.parse`, which rounds larger integers.
fn numbers_are_exact(value: &Value) -> bool {
    const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
    match value {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().map(i64::unsigned_abs))
            .is_some_and(|magnitude| magnitude <= MAX_SAFE_INTEGER),
        Value::Array(items) => items.iter().all(numbers_are_exact),
        Value::Object(fields) => fields.values().all(numbers_are_exact),
        _ => true,
    }
}

/// Whether every declared type names each of its members once.
///
/// A struct is encoded one declared field at a time, each value looked up by
/// name. A name declared twice would encode one value twice, and a message
/// could then carry a field that no declaration covers. This reads the decoded
/// definitions, so it sees the members exactly as the encoder will.
///
/// The decoder validates the domain type itself and does not keep it, so
/// only a domain type name may be absent from the decoded definitions.
pub(super) fn member_names_are_unique(types: &Types, type_names: &[String]) -> bool {
    type_names
        .iter()
        .all(|type_name| match types.get_type(type_name) {
            Some(TypeDefinition::Struct(definition)) => {
                all_distinct(definition.fields.iter().map(|field| field.name.as_str()))
            }
            Some(TypeDefinition::Enum(definition)) => all_distinct(
                definition
                    .variants
                    .iter()
                    .map(|variant| variant.name.as_str()),
            ),
            None => matches!(type_name.as_str(), "StarkNetDomain" | "StarknetDomain"),
        })
}

fn all_distinct<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    let mut seen = HashSet::new();
    names.all(|name| seen.insert(name))
}
