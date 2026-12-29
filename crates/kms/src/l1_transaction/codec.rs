//! The network's canonical encoding, as far as a transaction uses it:
//! integers are fixed-width little-endian, a list is a one-byte count then
//! its items, an optional field is one byte (0 absent, 1 present) then the
//! value, a flag is one byte (0 or 1), and nothing is padded.

use krusty_kms_common::{KmsError, Result};

const OPTION_ABSENT: u8 = 0;
const OPTION_PRESENT: u8 = 1;

/// The error of bytes that are not the encoding they should be.
pub(super) fn malformed(what: impl AsRef<str>) -> KmsError {
    KmsError::DeserializationError(format!("Starknet L1 transaction: {}", what.as_ref()))
}

/// The rule a list of `count` items breaks if it is longer than `cap`.
pub(super) fn over_cap(count: usize, what: &str, cap: usize) -> Option<String> {
    (count > cap).then(|| format!("{count} {what}, above the {cap} allowed"))
}

/// Appends a list: its count in one byte, then each item. The caller has
/// checked its cap, which is below 256.
pub(super) fn write_list<T>(out: &mut Vec<u8>, items: &[T], write: impl Fn(&mut Vec<u8>, &T)) {
    out.push(items.len() as u8);
    for item in items {
        write(out, item);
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

    pub(super) fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub(super) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(super) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(super) fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.array()?))
    }

    /// A flag: 0 or 1.
    pub(super) fn flag(&mut self, what: &str) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            byte => Err(malformed(format!("byte {byte} for the flag {what}"))),
        }
    }

    /// A list of at most `cap` items, each read by `read`.
    pub(super) fn list<T>(
        &mut self,
        what: &str,
        cap: usize,
        mut read: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let count = usize::from(self.u8()?);
        if let Some(rule) = over_cap(count, what, cap) {
            return Err(malformed(rule));
        }
        (0..count).map(|_| read(self)).collect()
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
