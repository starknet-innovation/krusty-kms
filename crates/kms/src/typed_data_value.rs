//! Per-value SNIP-12 encoding: the felt the message hash commits to for one
//! value of a validated document.

use super::{decode, encode_value, invalid_typed_data_error, Encoder};
use krusty_kms_common::Result;
use starknet_rust_core::types::typed_data::{
    CommonTypeReference, Revision, TypeDefinition, TypeReference, Value,
};
use starknet_types_core::felt::Felt;

/// Return the felt the SNIP-12 message hash commits to for one value of the
/// document's message, encoded under its declared type, as starknet.js's
/// `typedData.encodeValue` does. For a `merkletree` value this is the root
/// over its leaves; for a revision 1 `string`, its ByteArray hash.
///
/// `path` locates the value from the message root: a field name steps into a
/// struct, a decimal index (`"0"`, `"2"`) into an array or a merkle tree's
/// leaves, and a variant name followed by an index into an enum's tuple. For
/// example `["order", "legs", "2", "tree"]`. An empty path returns the hash
/// of the whole message struct. Preset types (`u256`, `TokenAmount`,
/// `NftId`) are leaves: a path may end at one but not step into its members.
///
/// The document is first checked exactly as by
/// [`compute_typed_data_message_hash`](crate::compute_typed_data_message_hash),
/// so a document that function refuses is refused here too. A path that does
/// not resolve to a value the message contains, or that reaches the domain
/// type, is rejected.
pub fn encode_typed_data_value(typed_data_json: &str, path: &[&str]) -> Result<Felt> {
    let decoded = decode(typed_data_json)?;
    // Run every check the full hash makes, domain included; the address does
    // not affect validation.
    decoded.message_hash(Felt::ZERO)?;
    let typed_data = &decoded.typed_data;
    let domain_name = match typed_data.revision() {
        Revision::V0 => "StarkNetDomain",
        Revision::V1 => "StarknetDomain",
    };
    encode_at(
        &Encoder::new(typed_data.encoder()),
        domain_name,
        typed_data.primary_type(),
        typed_data.message(),
        path,
    )
}

/// Follow `path` from `value` of type `type_ref`: a field name steps into a
/// struct, a decimal index into an array or merkle tree's leaves, and a
/// variant name then an index into an enum's active variant. The domain type
/// is refused: the encoder only knows its placeholder definition.
fn encode_at<R: TypeReference>(
    encoder: &Encoder,
    domain_name: &str,
    type_ref: &R,
    value: &Value,
    path: &[&str],
) -> Result<Felt> {
    if matches!(type_ref.common(), CommonTypeReference::Custom(name) if name == domain_name) {
        return Err(invalid_typed_data_error());
    }
    let Some((segment, rest)) = path.split_first() else {
        return encode_value(encoder, type_ref, value);
    };
    match type_ref.common() {
        CommonTypeReference::Custom(name) => {
            let Value::Object(object) = value else {
                return Err(invalid_typed_data_error());
            };
            let field_value = object
                .fields
                .get(*segment)
                .ok_or_else(invalid_typed_data_error)?;
            match encoder.types().get_type(name) {
                Some(TypeDefinition::Struct(definition)) if !type_ref.must_be_enum() => {
                    let field = definition
                        .fields
                        .iter()
                        .find(|field| field.name == *segment)
                        .ok_or_else(invalid_typed_data_error)?;
                    encode_at(encoder, domain_name, &field.r#type, field_value, rest)
                }
                Some(TypeDefinition::Enum(definition)) if !type_ref.must_be_struct() => {
                    let variant = definition
                        .variants
                        .iter()
                        .find(|variant| variant.name == *segment)
                        .ok_or_else(invalid_typed_data_error)?;
                    let (position, rest) =
                        rest.split_first().ok_or_else(invalid_typed_data_error)?;
                    let (index, item) = nth(field_value, position)?;
                    let item_type = variant
                        .tuple_types
                        .get(index)
                        .ok_or_else(invalid_typed_data_error)?;
                    encode_at(encoder, domain_name, item_type, item, rest)
                }
                _ => Err(invalid_typed_data_error()),
            }
        }
        CommonTypeReference::Array(item_type) => encode_at(
            encoder,
            domain_name,
            item_type,
            nth(value, segment)?.1,
            rest,
        ),
        CommonTypeReference::MerkleTree(leaf_type) => encode_at(
            encoder,
            domain_name,
            leaf_type,
            nth(value, segment)?.1,
            rest,
        ),
        _ => Err(invalid_typed_data_error()),
    }
}

/// The element of an array value at a canonical decimal index segment.
fn nth<'a>(value: &'a Value, segment: &str) -> Result<(usize, &'a Value)> {
    let Value::Array(array) = value else {
        return Err(invalid_typed_data_error());
    };
    let index = segment
        .parse::<usize>()
        .ok()
        .filter(|index| index.to_string() == segment)
        .ok_or_else(invalid_typed_data_error)?;
    let item = array
        .elements
        .get(index)
        .ok_or_else(invalid_typed_data_error)?;
    Ok((index, item))
}
