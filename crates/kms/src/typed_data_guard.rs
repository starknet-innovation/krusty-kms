//! Structural checks on typed-data documents, before and after decoding.

use super::super::RejectDuplicateKeys;
use serde::de::DeserializeSeed;
use serde_json::Value;
use starknet_rust_core::types::typed_data::{TypeDefinition, Types};
use std::collections::HashSet;

pub(super) fn reject_duplicate_json_keys(json: &str) -> serde_json::Result<()> {
    let mut deserializer = serde_json::Deserializer::from_str(json);
    RejectDuplicateKeys.deserialize(&mut deserializer)?;
    deserializer.end()
}

/// The names under which the document declares its types.
pub(super) fn declared_type_names(types: &Value) -> Option<Vec<String>> {
    Some(types.as_object()?.keys().cloned().collect())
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
