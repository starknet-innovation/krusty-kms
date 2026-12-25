//! Narrow starknet.js compatibility for values the pinned SNIP-12 encoder differs on.

use super::{domain::domain_type_hash, invalid_typed_data_error};
use krusty_kms_common::Result;
use starknet_crypto::{pedersen_hash, poseidon_hash, poseidon_hash_many};
use starknet_rust_core::{
    crypto::compute_hash_on_elements,
    types::typed_data::{
        CommonTypeReference, EnumDefinition, ObjectValue, Revision, StructDefinition,
        TypeDefinition, TypeReference, Value,
    },
    types::TypedData as StarknetTypedData,
    utils::{cairo_short_string_to_felt, starknet_keccak},
};
use starknet_types_core::felt::Felt;

#[path = "typed_data_cache.rs"]
mod cache;
#[path = "typed_data_decode.rs"]
mod decode;
#[path = "typed_data_guard.rs"]
mod guard;
#[path = "typed_data_strings.rs"]
mod strings;
#[path = "typed_data_value.rs"]
mod value;
use decode::decode;
// Not the reference encoder: ask this wrapper for type hashes, which it keeps.
use cache::CachingEncoder as Encoder;
pub use value::encode_typed_data_value;

pub(super) fn compute_typed_data_message_hash_impl(
    typed_data_json: &str,
    account_address: &Felt,
) -> Result<Felt> {
    decode(typed_data_json)?.message_hash(*account_address)
}

/// The SNIP-12 message hash of a decoded document, with its domain hashed
/// from the declared domain type as starknet.js does.
pub(super) fn message_hash(
    typed_data: &StarknetTypedData,
    definition: &StructDefinition,
    domain_value: &Value,
    address: Felt,
) -> Result<Felt> {
    let revision = typed_data.revision();
    let domain_name = match revision {
        Revision::V0 => "StarkNetDomain",
        Revision::V1 => "StarknetDomain",
    };
    let encoder = &Encoder::new(typed_data.encoder());
    let domain_type_hash = domain_type_hash(revision, domain_name, definition);
    let domain_hash = encode_struct(encoder, domain_type_hash, definition, domain_value)?;
    let primary_type = typed_data.primary_type();
    let message_hash = if primary_type.common().is_domain(domain_name) {
        encode_struct(encoder, domain_type_hash, definition, typed_data.message())?
    } else {
        // The message is always a struct: starknet.js hashes the primary type
        // as one, so it takes a declared struct or a revision 1 preset
        // (revision 0 presets are refused on decoding). A basic, array,
        // merkle tree or enum primary type would instead put a bare value
        // where a struct hash belongs.
        let is_struct = match primary_type.common() {
            CommonTypeReference::Custom(name) => matches!(
                encoder.types().get_type(name),
                Some(TypeDefinition::Struct(_))
            ),
            CommonTypeReference::U256
            | CommonTypeReference::TokenAmount
            | CommonTypeReference::NftId => revision == Revision::V1,
            _ => false,
        };
        if !is_struct {
            return Err(invalid_typed_data_error());
        }
        encode_value(encoder, primary_type, typed_data.message())?
    };
    let prefix =
        cairo_short_string_to_felt("StarkNet Message").map_err(|_| invalid_typed_data_error())?;
    Ok(hash_elements(
        revision,
        &[prefix, domain_hash, address, message_hash],
    ))
}

trait DomainReference {
    fn is_domain(&self, domain_name: &str) -> bool;
}

impl DomainReference for CommonTypeReference<'_> {
    fn is_domain(&self, domain_name: &str) -> bool {
        matches!(self, Self::Custom(name) if *name == domain_name)
    }
}

fn hash_elements(revision: Revision, elements: &[Felt]) -> Felt {
    match revision {
        Revision::V0 => compute_hash_on_elements(elements),
        Revision::V1 => poseidon_hash_many(elements),
    }
}

fn hash_pair(revision: Revision, a: Felt, b: Felt) -> Felt {
    match revision {
        Revision::V0 => pedersen_hash(&a, &b),
        Revision::V1 => poseidon_hash(a, b),
    }
}

fn encode_struct(
    encoder: &Encoder,
    type_hash: Felt,
    definition: &StructDefinition,
    value: &Value,
) -> Result<Felt> {
    let Value::Object(object) = value else {
        return Err(invalid_typed_data_error());
    };
    if object.fields.len() != definition.fields.len() {
        return Err(invalid_typed_data_error());
    }
    let mut encoded = Vec::with_capacity(definition.fields.len() + 1);
    encoded.push(type_hash);
    for field in &definition.fields {
        let value = object
            .fields
            .get(&field.name)
            .ok_or_else(invalid_typed_data_error)?;
        encoded.push(encode_value(encoder, &field.r#type, value)?);
    }
    Ok(hash_elements(encoder.revision(), &encoded))
}

fn encode_enum(
    encoder: &Encoder,
    definition: &EnumDefinition,
    value: &ObjectValue,
) -> Result<Felt> {
    if value.fields.len() != 1 {
        return Err(invalid_typed_data_error());
    }
    let (variant_name, tuple) = value.fields.first().ok_or_else(invalid_typed_data_error)?;
    let (index, variant) = definition
        .variants
        .iter()
        .enumerate()
        .find(|(_, variant)| variant.name == *variant_name)
        .ok_or_else(invalid_typed_data_error)?;
    let Value::Array(tuple) = tuple else {
        return Err(invalid_typed_data_error());
    };
    if tuple.elements.len() != variant.tuple_types.len() {
        return Err(invalid_typed_data_error());
    }
    let mut encoded = vec![Felt::from(index)];
    // starknet.js reads a unit variant's `()` as one empty subtype, which it hashes as zero.
    encoded.extend(variant.tuple_types.is_empty().then_some(Felt::ZERO));
    for (type_ref, value) in variant.tuple_types.iter().zip(&tuple.elements) {
        encoded.push(encode_value(encoder, type_ref, value)?);
    }
    Ok(hash_elements(encoder.revision(), &encoded))
}

fn encode_merkle(
    encoder: &Encoder,
    leaf_type: &starknet_rust_core::types::typed_data::InlineTypeReference,
    value: &Value,
) -> Result<Felt> {
    let Value::Array(leaves) = value else {
        return Err(invalid_typed_data_error());
    };
    if leaves.elements.is_empty() {
        return Err(invalid_typed_data_error());
    }
    let mut layer = leaves
        .elements
        .iter()
        .map(|leaf| encode_value(encoder, leaf_type, leaf))
        .collect::<Result<Vec<_>>>()?;
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => hash_pair(encoder.revision(), (*a).min(*b), (*a).max(*b)),
                [a] => hash_pair(encoder.revision(), Felt::ZERO, *a),
                _ => unreachable!(),
            })
            .collect();
    }
    Ok(layer[0])
}

fn encode_value<R: TypeReference>(encoder: &Encoder, type_ref: &R, value: &Value) -> Result<Felt> {
    match type_ref.common() {
        CommonTypeReference::Custom(name) => {
            let definition = encoder
                .types()
                .get_type(name)
                .ok_or_else(invalid_typed_data_error)?;
            match definition {
                TypeDefinition::Struct(definition) if !type_ref.must_be_enum() => encode_struct(
                    encoder,
                    encoder
                        .type_hash(name)
                        .ok_or_else(invalid_typed_data_error)?,
                    definition,
                    value,
                ),
                TypeDefinition::Enum(definition) if !type_ref.must_be_struct() => {
                    let Value::Object(object) = value else {
                        return Err(invalid_typed_data_error());
                    };
                    encode_enum(encoder, definition, object)
                }
                _ => Err(invalid_typed_data_error()),
            }
        }
        CommonTypeReference::Array(element) => {
            let Value::Array(array) = value else {
                return Err(invalid_typed_data_error());
            };
            let encoded = array
                .elements
                .iter()
                .map(|item| encode_value(encoder, element, item))
                .collect::<Result<Vec<_>>>()?;
            Ok(hash_elements(encoder.revision(), &encoded))
        }
        CommonTypeReference::MerkleTree(leaf) => encode_merkle(encoder, leaf, value),
        _ => encode_primitive(encoder, type_ref, value),
    }
}

fn encode_primitive<R: TypeReference>(
    encoder: &Encoder,
    type_ref: &R,
    value: &Value,
) -> Result<Felt> {
    let read = strings::as_starknet_js_reads(encoder.revision(), &type_ref.common(), value);
    let value: &Value = &*read.ok_or_else(invalid_typed_data_error)?;
    match type_ref.common() {
        CommonTypeReference::I128 => {
            let integer = match value {
                Value::SignedInteger(value) => *value,
                Value::UnsignedInteger(value) => {
                    i128::try_from(*value).map_err(|_| invalid_typed_data_error())?
                }
                Value::String(value) => value
                    .parse::<i128>()
                    .map_err(|_| invalid_typed_data_error())?,
                _ => return Err(invalid_typed_data_error()),
            };
            encoder
                .encode_value(type_ref, &Value::SignedInteger(integer))
                .map_err(|_| invalid_typed_data_error())
        }
        CommonTypeReference::Selector => {
            if let Value::String(raw) = value {
                if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    if hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                        if hex.is_empty() {
                            return Err(invalid_typed_data_error());
                        }
                        return Felt::from_hex(&format!("0x{hex}"))
                            .map_err(|_| invalid_typed_data_error());
                    }
                }
                // The pinned encoder maps the default entry point names to
                // zero; starknet.js hashes every name.
                if raw.is_ascii() {
                    return Ok(starknet_keccak(raw.as_bytes()));
                }
            }
            encoder
                .encode_value(type_ref, value)
                .map_err(|_| invalid_typed_data_error())
        }
        _ => encoder
            .encode_value(type_ref, value)
            .map_err(|_| invalid_typed_data_error()),
    }
}
