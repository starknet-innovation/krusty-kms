//! Structural checks on typed-data documents, before and after decoding.

use super::super::{CanonicalTypedDataEnvelope, RejectDuplicateKeys};
use serde::de::DeserializeSeed;
use serde_json::{Map, Value};
use starknet_rust_core::types::typed_data::{Revision, TypeDefinition, Types};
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

const PRESET_TYPE_NAMES: [&str; 3] = ["u256", "TokenAmount", "NftId"];

/// Whether the pinned parser reads every type name and reference as
/// starknet.js does (#275). Built-in and preset names are refused when the
/// domain is decoded; these are the remaining shapes the two read apart.
pub(super) fn names_parse_alike(
    revision: Revision,
    types: &Map<String, Value>,
    primary_type: &Value,
) -> bool {
    let fields = || types.values().filter_map(Value::as_array).flatten();
    if !types.keys().all(|name| is_plain_custom_type_name(name))
        || fields().any(|field| {
            str_of(field, "name").is_some_and(|name| !is_plain_field_name(name))
                || str_of(field, "type").is_some_and(has_padded_variant_type)
        })
    {
        return false;
    }
    if revision == Revision::V1 {
        return true;
    }
    // starknet.js revision 0 hashes an undeclared preset as a felt and an enum
    // definition (variant types start with `(`) as a struct; the pinned
    // encoder applies the revision 1 meaning to both.
    let is_preset = |name: Option<&str>| {
        name.is_some_and(|name| PRESET_TYPE_NAMES.contains(&name.trim_end_matches('*')))
    };
    !(is_preset(primary_type.as_str())
        || fields().any(|field| {
            let field_type = str_of(field, "type");
            field_type == Some("enum")
                || field_type.is_some_and(|t| t.trim_start().starts_with('('))
                || is_preset(field_type)
                || is_preset(str_of(field, "contains"))
        }))
}

fn str_of<'a>(field: &'a Value, key: &str) -> Option<&'a str> {
    field.get(key).and_then(Value::as_str)
}

/// starknet.js resolves a type string against the declared names verbatim, so
/// it agrees with the pinned parser only on names that parser reads back as
/// the same custom type: not empty (starknet.js reads a unit variant `()` as
/// depending on a type named `""`), not an array (`*`) or enum tuple, and
/// without surrounding whitespace, which the parser trims in enum variants.
fn is_plain_custom_type_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with('*')
        && !name.contains(['(', ')', ','])
        && name.trim() == name
        && is_portable_name(name)
}

/// Field names may not hold the type-signature delimiters `:`, `(`, `)` or
/// `,`, in either revision, so a signature has only one reading.
fn is_plain_field_name(name: &str) -> bool {
    !name.contains([':', '(', ')', ',']) && is_portable_name(name)
}

/// Revision 1 escapes `"`, `\` and control characters in type signatures
/// where starknet.js does not, and the two sort dependency names differently
/// (UTF-8 bytes versus UTF-16 units) only for characters above U+FFFF.
/// starknet.js also reads some enum variant types differently when they hold
/// U+2028 or U+2029; field names are refused them only as a safety margin.
fn is_portable_name(name: &str) -> bool {
    !name.chars().any(|c| {
        matches!(c, '"' | '\\' | '\u{2028}' | '\u{2029}') || !(' '..='\u{FFFF}').contains(&c)
    })
}

/// The pinned parser trims each type in an enum variant tuple such as
/// `(felt, felt)`; starknet.js keeps the spaces in the type signature.
fn has_padded_variant_type(field_type: &str) -> bool {
    field_type
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|inner| inner.split(',').any(|part| part.trim() != part))
}
