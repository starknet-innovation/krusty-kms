//! Decoding a SNIP-12 document through every structural check the message
//! hash makes, shared by the full hash and per-value encoding.

use super::super::{domain, invalid_typed_data_error, MAX_TYPED_DATA_JSON_BYTES};
use super::{guard, message_hash};
use krusty_kms_common::{KmsError, Result};
use starknet_rust_core::types::{
    typed_data::{Revision, StructDefinition, Value},
    TypedData as StarknetTypedData,
};
use starknet_types_core::felt::Felt;

/// A document past every structural check, with what `message_hash` needs.
pub(super) struct Decoded {
    pub(super) typed_data: StarknetTypedData,
    /// The declared domain type, which the domain is hashed from.
    definition: StructDefinition,
    domain_value: Value,
}

impl Decoded {
    /// The full message hash for `address`, which also validates the domain.
    pub(super) fn message_hash(&self, address: Felt) -> Result<Felt> {
        message_hash(
            &self.typed_data,
            &self.definition,
            &self.domain_value,
            address,
        )
    }
}

pub(super) fn decode(typed_data_json: &str) -> Result<Decoded> {
    if typed_data_json.len() > MAX_TYPED_DATA_JSON_BYTES {
        return Err(KmsError::SerializationError(format!(
            "typed data JSON exceeds the {} byte limit",
            MAX_TYPED_DATA_JSON_BYTES
        )));
    }

    let (envelope, type_names) =
        guard::decode_envelope(typed_data_json).ok_or_else(invalid_typed_data_error)?;
    // As in starknet.js, the domain's revision value selects the revision and
    // so which domain type applies.
    let revision = match &envelope.domain.revision {
        None => Revision::V0,
        Some(value) => {
            serde_json::from_value(value.clone()).map_err(|_| invalid_typed_data_error())?
        }
    };
    // starknet.js accepts revision 0 only as an absent value or the string
    // "0"; the pinned decoder also accepts the number 0.
    if revision == Revision::V0
        && envelope
            .domain
            .revision
            .as_ref()
            .is_some_and(|value| value != "0")
    {
        return Err(invalid_typed_data_error());
    }
    let serde_json::Value::Object(types) = envelope.types else {
        return Err(invalid_typed_data_error());
    };
    if !guard::names_parse_alike(revision, &types, &envelope.primary_type) {
        return Err(invalid_typed_data_error());
    }
    let (typed_data, definition) =
        domain::decode(revision, types, envelope.primary_type, envelope.message)?;
    if !guard::member_names_are_unique(typed_data.encoder().types(), &type_names) {
        return Err(invalid_typed_data_error());
    }

    let mut domain =
        serde_json::to_value(&envelope.domain).map_err(|_| invalid_typed_data_error())?;
    if !definition
        .fields
        .iter()
        .any(|field| field.name == "revision")
    {
        // An undeclared revision only selects the revision. Every other
        // domain value must be declared, or encode_struct rejects it, so the
        // signature covers everything a wallet would display.
        domain
            .as_object_mut()
            .ok_or_else(invalid_typed_data_error)?
            .remove("revision");
    }
    let domain_value: Value =
        serde_json::from_value(domain).map_err(|_| invalid_typed_data_error())?;
    Ok(Decoded {
        typed_data,
        definition,
        domain_value,
    })
}
