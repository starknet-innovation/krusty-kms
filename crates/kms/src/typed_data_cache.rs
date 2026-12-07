//! Type hashes computed once per hashed document.

use starknet_rust_core::types::typed_data::Encoder;
use starknet_types_core::felt::Felt;
use std::{cell::RefCell, collections::HashMap, ops::Deref};

/// The reference encoder plus the type hashes it has produced so far.
///
/// A type hash covers the type's whole dependency signature, so the encoder
/// rebuilds and hashes that signature on every request. A message can hold
/// many values of one type; keeping the result makes that cost per type
/// instead of per value.
pub(super) struct CachingEncoder<'a> {
    encoder: &'a Encoder,
    type_hashes: RefCell<HashMap<String, Felt>>,
}

impl<'a> CachingEncoder<'a> {
    pub(super) fn new(encoder: &'a Encoder) -> Self {
        Self {
            encoder,
            type_hashes: RefCell::new(HashMap::new()),
        }
    }

    /// The type hash of a declared type, or `None` if the type or one of its
    /// dependencies is not declared.
    pub(super) fn type_hash(&self, type_name: &str) -> Option<Felt> {
        if let Some(type_hash) = self.type_hashes.borrow().get(type_name) {
            return Some(*type_hash);
        }
        let type_hash = self.encoder.types().get_type_hash(type_name).ok()?;
        self.type_hashes
            .borrow_mut()
            .insert(type_name.to_owned(), type_hash);
        Some(type_hash)
    }
}

impl Deref for CachingEncoder<'_> {
    type Target = Encoder;

    fn deref(&self) -> &Encoder {
        self.encoder
    }
}

#[cfg(test)]
mod tests {
    use super::CachingEncoder;
    use starknet_rust_core::types::TypedData;
    use starknet_types_core::felt::Felt;

    fn typed_data() -> TypedData {
        serde_json::from_value(serde_json::json!({
            "types": {
                "StarknetDomain": [
                    {"name": "name", "type": "shortstring"},
                    {"name": "version", "type": "shortstring"},
                    {"name": "chainId", "type": "shortstring"},
                    {"name": "revision", "type": "shortstring"}
                ],
                "Msg": [{"name": "inner", "type": "Inner"}],
                "Inner": [{"name": "value", "type": "felt"}]
            },
            "primaryType": "Msg",
            "domain": {"name": "Example", "version": "1", "chainId": "SN_MAIN", "revision": "1"},
            "message": {"inner": {"value": "0x1"}}
        }))
        .unwrap()
    }

    #[test]
    fn repeated_lookups_return_the_stored_hash() {
        let typed_data = typed_data();
        let types = typed_data.encoder().types();
        let encoder = CachingEncoder::new(typed_data.encoder());

        // The first lookup of each name computes and stores the reference hash.
        for name in ["Msg", "Inner"] {
            assert_eq!(encoder.type_hash(name), types.get_type_hash(name).ok());
        }
        assert_ne!(encoder.type_hash("Msg"), encoder.type_hash("Inner"));
        assert_eq!(encoder.type_hashes.borrow().len(), 2);

        // Mark each stored entry. A later lookup that recomputed the hash
        // would not return the mark.
        for (name, mark) in [("Msg", Felt::ONE), ("Inner", Felt::TWO)] {
            encoder
                .type_hashes
                .borrow_mut()
                .insert(name.to_owned(), mark);
        }
        assert_eq!(encoder.type_hash("Msg"), Some(Felt::ONE));
        assert_eq!(encoder.type_hash("Inner"), Some(Felt::TWO));
        assert_eq!(encoder.type_hashes.borrow().len(), 2);
    }

    #[test]
    fn undeclared_type_is_not_stored() {
        let typed_data = typed_data();
        let encoder = CachingEncoder::new(typed_data.encoder());

        assert_eq!(encoder.type_hash("Missing"), None);
        assert!(encoder.type_hashes.borrow().is_empty());
    }
}
