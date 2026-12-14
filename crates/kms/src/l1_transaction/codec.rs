//! The network's canonical encoding, as far as a transaction body uses it:
//! integers are fixed-width little-endian, a list is a `u32` count then its
//! items, an optional field is one byte (0 absent, 1 present) then the value,
//! and nothing is padded.

use super::L1_HASH_BYTES;
use krusty_kms_common::{KmsError, Result};

const OPTION_ABSENT: u8 = 0;
const OPTION_PRESENT: u8 = 1;

/// The error of bytes that are not the encoding they should be.
pub(super) fn malformed(what: impl AsRef<str>) -> KmsError {
    KmsError::DeserializationError(format!("Starknet L1 transaction: {}", what.as_ref()))
}

/// Appends a list of 32-byte items. The caller has checked its cap, which is
/// far below `u32::MAX`.
pub(super) fn write_hashes(out: &mut Vec<u8>, items: &[[u8; L1_HASH_BYTES]]) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        out.extend_from_slice(item);
    }
}

/// Appends an optional field.
pub(super) fn write_option<T>(
    out: &mut Vec<u8>,
    field: Option<&T>,
    write: impl FnOnce(&mut Vec<u8>, &T),
) {
    match field {
        None => out.push(OPTION_ABSENT),
        Some(value) => {
            out.push(OPTION_PRESENT);
            write(out, value);
        }
    }
}

/// A cursor over untrusted bytes. Every read is bounds-checked, and a count
/// is checked against its cap before anything is allocated.
pub(super) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub(super) fn array<const L: usize>(&mut self) -> Result<[u8; L]> {
        let (head, rest) = self
            .rest
            .split_first_chunk::<L>()
            .ok_or_else(|| malformed("the bytes end early"))?;
        self.rest = rest;
        Ok(*head)
    }

    /// The next `len` bytes.
    pub(super) fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or_else(|| malformed("the bytes end early"))?;
        self.rest = rest;
        Ok(head)
    }

    /// The next byte, not consumed.
    pub(super) fn peek(&self) -> Result<u8> {
        self.rest
            .first()
            .copied()
            .ok_or_else(|| malformed("the bytes end early"))
    }

    pub(super) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(super) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(super) fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.array()?))
    }

    /// A list's count, at most `cap`.
    pub(super) fn count(&mut self, what: &str, cap: usize) -> Result<usize> {
        let count = u32::from_le_bytes(self.array()?);
        match usize::try_from(count) {
            Ok(count) if count <= cap => Ok(count),
            _ => Err(malformed(format!(
                "{count} {what}, above the {cap} allowed"
            ))),
        }
    }

    /// A list of at most `cap` 32-byte items.
    pub(super) fn hashes(&mut self, what: &str, cap: usize) -> Result<Vec<[u8; L1_HASH_BYTES]>> {
        let count = self.count(what, cap)?;
        (0..count).map(|_| self.array()).collect()
    }

    /// An optional field that `read` reads when present.
    pub(super) fn option<T>(
        &mut self,
        what: &str,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Option<T>> {
        match self.u8()? {
            OPTION_ABSENT => Ok(None),
            OPTION_PRESENT => read(self).map(Some),
            byte => Err(malformed(format!("byte {byte} before the optional {what}"))),
        }
    }

    /// The bytes not read yet.
    pub(super) fn remaining(&self) -> usize {
        self.rest.len()
    }
}
