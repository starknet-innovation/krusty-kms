//! The name of a Starknet L1 chain, and the transaction hash that commits to
//! it.

use super::TX_HASH_TAG;
use ::blake2::{Blake2s256, Digest};
use core::fmt;
use core::str::FromStr;
use krusty_kms_common::{KmsError, Result};

/// Bytes of a chain ID in a hash, and the longest name.
const CHAIN_ID_BYTES: usize = 32;

/// The ID of a Starknet L1 chain: a name of 1 to 32 characters, each an
/// uppercase ASCII letter, a digit or `_`. A node gives its own as the
/// `chain_id` of `spq_getNetwork`.
///
/// A transaction's hash commits to it, as the name's bytes padded on the
/// right with zeros to 32. Any valid name parses, known here or not, so a
/// wallet should check the name against the chain it means to sign for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct L1ChainId([u8; CHAIN_ID_BYTES]);

impl L1ChainId {
    /// `SNL1_MAINNET`, which the network reserves and does not run yet.
    pub const MAINNET: Self = Self::padded(b"SNL1_MAINNET");
    /// `SNL1_TESTNET`, the public test network.
    pub const TESTNET: Self = Self::padded(b"SNL1_TESTNET");
    /// `SNL1_DEVNET`, the default name of a development network. Chains that
    /// share a name share signatures.
    pub const DEVNET: Self = Self::padded(b"SNL1_DEVNET");

    /// `name` padded with zeros. The caller has checked it.
    const fn padded(name: &[u8]) -> Self {
        let mut bytes = [0; CHAIN_ID_BYTES];
        bytes.split_at_mut(name.len()).0.copy_from_slice(name);
        Self(bytes)
    }

    /// The name, without padding.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0)
            .expect("a chain ID is ASCII")
            .trim_end_matches('\0')
    }

    /// The hash, on this chain, of the body with that encoding.
    pub(super) fn hash_of_encoding(&self, encoding: &[u8]) -> [u8; 32] {
        Blake2s256::new()
            .chain_update((TX_HASH_TAG.len() as u32).to_le_bytes())
            .chain_update(TX_HASH_TAG)
            .chain_update(self.0)
            .chain_update(encoding)
            .finalize()
            .into()
    }
}

/// The chain ID with that name. Nothing is trimmed and no case is changed.
///
/// # Errors
///
/// [`KmsError::DeserializationError`] for a string that is no chain's name.
impl FromStr for L1ChainId {
    type Err = KmsError;

    fn from_str(name: &str) -> Result<Self> {
        let allowed = |byte| matches!(byte, b'A'..=b'Z' | b'0'..=b'9' | b'_');
        if !(1..=CHAIN_ID_BYTES).contains(&name.len()) || !name.bytes().all(allowed) {
            return Err(KmsError::DeserializationError(
                "a Starknet L1 chain ID is 1 to 32 characters of A-Z, 0-9 and _".to_string(),
            ));
        }
        Ok(Self::padded(name.as_bytes()))
    }
}

impl fmt::Debug for L1ChainId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "L1ChainId({self})")
    }
}

impl fmt::Display for L1ChainId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}
