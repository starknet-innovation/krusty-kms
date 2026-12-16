//! Account definitions and salted first-use declarations from ledger_core.

use super::codec::{decode_error, hash, invalid, malformed, write_hashes, write_option, Reader};
use super::{
    L1DefinitionChange, L1GuardianChange, L1RecoveryDelay, L1_MAX_KEYS, L1_MAX_WATCHTOWERS,
};
use krusty_kms_common::Result;

pub(super) const MAX_DELAY_SECONDS: u64 = 365 * 24 * 60 * 60;
// Two counts, threshold, three delays (the third optional), guardian option and lists.
const MAX_DEFINITION_BYTES: usize = 8 + 1 + 16 + 9 + 33 + 32 * (L1_MAX_KEYS + L1_MAX_WATCHTOWERS);
pub(super) const MAX_DECLARATION_BYTES: usize = MAX_DEFINITION_BYTES + 32;

/// A structurally valid Starknet L1 account configuration. Each key hash is
/// [`l1_address`](crate::l1_address) of that key. The network may impose
/// tighter limits on delays and watchtowers. The current devnet can carry
/// only one signature per role, even though definitions support higher thresholds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1AccountDefinition {
    key_hashes: Vec<[u8; 32]>,
    threshold: u8,
    transfer_delay_seconds: u64,
    owner_delay_seconds: u64,
    recovery_delay: L1RecoveryDelay,
    watchtowers: Vec<[u8; 32]>,
    guardian: Option<[u8; 32]>,
}

impl L1AccountDefinition {
    /// Build a canonical definition without silently sorting or deduplicating keys.
    ///
    /// # Errors
    ///
    /// Lists exceed their caps or are not strictly increasing, the threshold
    /// is unreachable, or delays are out of order, longer than 365 days, or
    /// allow recovery without a guardian.
    pub fn new(
        key_hashes: Vec<[u8; 32]>,
        threshold: u8,
        transfer_delay_seconds: u64,
        owner_delay_seconds: u64,
        recovery_delay: L1RecoveryDelay,
        watchtowers: Vec<[u8; 32]>,
        guardian: Option<[u8; 32]>,
    ) -> Result<Self> {
        check_keys(&key_hashes, threshold)?;
        check_delays(transfer_delay_seconds, owner_delay_seconds, recovery_delay)?;
        check_watchtowers(&watchtowers)?;
        if guardian.is_none() && recovery_delay != L1RecoveryDelay::Never {
            return Err(invalid("recovery requires a guardian"));
        }
        Ok(Self {
            key_hashes,
            threshold,
            transfer_delay_seconds,
            owner_delay_seconds,
            recovery_delay,
            watchtowers,
            guardian,
        })
    }

    /// An account without a configuration row has one key hash equal to its address.
    pub fn initial(address: [u8; 32]) -> Self {
        Self::new(vec![address], 1, 0, 0, L1RecoveryDelay::Never, vec![], None)
            .expect("the initial definition is valid for every address")
    }

    /// Apply a partial change atomically. Unspecified fields retain their old values.
    ///
    /// # Errors
    ///
    /// As [`Self::new`] for the resulting complete definition.
    pub fn with_change(&self, change: &L1DefinitionChange) -> Result<Self> {
        // Refuse oversized caller-owned lists before cloning either one.
        change.check()?;
        let guardian = match change.guardian {
            L1GuardianChange::Keep => self.guardian,
            L1GuardianChange::Set(address) => Some(address),
            L1GuardianChange::Clear => None,
        };
        Self::new(
            change
                .key_hashes
                .as_ref()
                .unwrap_or(&self.key_hashes)
                .clone(),
            change.threshold.unwrap_or(self.threshold),
            change
                .transfer_delay_seconds
                .unwrap_or(self.transfer_delay_seconds),
            change
                .owner_delay_seconds
                .unwrap_or(self.owner_delay_seconds),
            change.recovery_delay.unwrap_or(self.recovery_delay),
            change
                .watchtowers
                .as_ref()
                .unwrap_or(&self.watchtowers)
                .clone(),
            guardian,
        )
    }

    /// Sorted, distinct hashes of the account's signing keys.
    pub fn key_hashes(&self) -> &[[u8; 32]] {
        &self.key_hashes
    }
    /// Number of those keys required to sign.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }
    /// Transfer delay in seconds of block time.
    pub fn transfer_delay_seconds(&self) -> u64 {
        self.transfer_delay_seconds
    }
    /// Delay in seconds when the owner alone requests a change.
    pub fn owner_delay_seconds(&self) -> u64 {
        self.owner_delay_seconds
    }
    /// Delay when the guardian alone requests recovery.
    pub fn recovery_delay(&self) -> L1RecoveryDelay {
        self.recovery_delay
    }
    /// Sorted, distinct watchtower addresses.
    pub fn watchtowers(&self) -> &[[u8; 32]] {
        &self.watchtowers
    }
    /// Guardian account, if any.
    pub fn guardian(&self) -> Option<[u8; 32]> {
        self.guardian
    }

    fn write(&self, out: &mut Vec<u8>) {
        write_hashes(out, &self.key_hashes);
        out.push(self.threshold);
        out.extend_from_slice(&self.transfer_delay_seconds.to_le_bytes());
        out.extend_from_slice(&self.owner_delay_seconds.to_le_bytes());
        self.recovery_delay.write(out);
        write_hashes(out, &self.watchtowers);
        write_option(out, self.guardian.as_ref(), |out, address| {
            out.extend_from_slice(address)
        });
    }

    /// Canonical definition bytes without a salt, pending change or cancellation counter.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_DEFINITION_BYTES);
        self.write(&mut bytes);
        assert!(bytes.len() <= MAX_DEFINITION_BYTES);
        bytes
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        Self::new(
            reader.hashes("key hashes", L1_MAX_KEYS)?,
            reader.u8()?,
            reader.u64()?,
            reader.u64()?,
            L1RecoveryDelay::read(reader)?,
            reader.hashes("watchtowers", L1_MAX_WATCHTOWERS)?,
            reader.option("guardian", Reader::array)?,
        )
        .map_err(decode_error)
    }

    /// Read exactly one canonical definition.
    ///
    /// # Errors
    ///
    /// Truncation, trailing bytes, invalid tags or any rule of [`Self::new`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let result = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the definition"));
        }
        Ok(result)
    }
}

/// A first-use declaration. Its salt is part of the address. Retain the
/// original declaration even after the account changes its configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1AccountDeclaration {
    /// The initial account configuration.
    pub definition: L1AccountDefinition,
    /// Public salt chosen by the wallet.
    pub salt: [u8; 32],
}

impl L1AccountDeclaration {
    /// Hash the initial definition and salt under the declaration domain.
    /// The resulting address survives later configuration changes.
    pub fn address(&self) -> [u8; 32] {
        hash(b"SNPQ/ACCOUNT/v0", &self.encode())
    }

    /// Canonical declaration, with the salt last.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_DECLARATION_BYTES);
        self.write(&mut bytes);
        assert!(bytes.len() <= MAX_DECLARATION_BYTES);
        bytes
    }

    /// Read one declaration with no padding or trailing data.
    ///
    /// # Errors
    ///
    /// Refuses an invalid definition or a salt of the wrong size.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let declaration = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the declaration"));
        }
        Ok(declaration)
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        self.definition.write(out);
        out.extend_from_slice(&self.salt);
    }

    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            definition: L1AccountDefinition::read(reader)?,
            salt: reader.array()?,
        })
    }
}

pub(super) fn check_keys(keys: &[[u8; 32]], threshold: u8) -> Result<()> {
    if !(1..=L1_MAX_KEYS).contains(&keys.len()) || !keys.is_sorted_by(|a, b| a < b) {
        return Err(invalid("expected 1–8 strictly increasing key hashes"));
    }
    if !(1..=keys.len()).contains(&usize::from(threshold)) {
        return Err(invalid("key threshold out of range"));
    }
    Ok(())
}

pub(super) fn check_watchtowers(watchtowers: &[[u8; 32]]) -> Result<()> {
    if watchtowers.len() > L1_MAX_WATCHTOWERS || !watchtowers.is_sorted_by(|a, b| a < b) {
        return Err(invalid(
            "expected at most 8 strictly increasing watchtowers",
        ));
    }
    Ok(())
}

pub(super) fn check_delays(transfer: u64, owner: u64, recovery: L1RecoveryDelay) -> Result<()> {
    let upper = match recovery {
        L1RecoveryDelay::Never => MAX_DELAY_SECONDS,
        L1RecoveryDelay::After(seconds) => seconds,
    };
    if transfer > owner || owner > upper || upper > MAX_DELAY_SECONDS {
        return Err(invalid("expected transfer ≤ owner ≤ recovery ≤ 365 days"));
    }
    Ok(())
}
