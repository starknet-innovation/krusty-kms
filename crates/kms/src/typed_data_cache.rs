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
