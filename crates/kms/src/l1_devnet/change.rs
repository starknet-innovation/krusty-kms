//! A change to an account's definition: the payload of the second action.

use super::codec::{decode_error, invalid, malformed, write_hashes, write_option, Reader};
use super::definition::{check_delays, check_keys, check_watchtowers};
use super::{L1_MAX_KEYS, L1_MAX_WATCHTOWERS};
use krusty_kms_common::Result;

// Seven tags, two list counts, threshold, delays, guardian and lists.
pub(super) const MAX_CHANGE_BYTES: usize =
    7 + 8 + 1 + 16 + 9 + 32 + 32 * (L1_MAX_KEYS + L1_MAX_WATCHTOWERS);

const RECOVERY_NEVER: u8 = 0;
const RECOVERY_AFTER: u8 = 1;
const GUARDIAN_KEPT: u8 = 0;
const GUARDIAN_CLEARED: u8 = 1;
const GUARDIAN_SET: u8 = 2;

/// How long the guardian alone waits before it changes the account's keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryDelay {
    /// The guardian alone changes nothing.
    Never,
    /// The guardian alone waits this many seconds of block time.
    After(u64),
}

/// What a definition change does to the account's guardian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum GuardianChange {
    /// The guardian stays as it is.
    #[default]
    Keep,
    /// The account has no guardian from the change on.
    Clear,
    /// The account at this address is the guardian from the change on.
    Set([u8; 32]),
}

/// A change to some fields of an account's definition. A field that is `None`
/// does not change, and a list that changes is given whole. On inclusion
/// every change immediately cancels all waiting transfers and replaces
/// any change still pending, even if the new definition takes effect later.
/// The default requests this cancellation without changing any fields.
///
/// Encoding checks constraints on the fields supplied here. Call
/// [`AccountDefinition::with_change`](super::AccountDefinition::with_change)
/// to check the resulting configuration against the unchanged fields too.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DefinitionChange {
    /// The hashes of the keys that sign from the change on: for a key alone,
    /// [`l1_address`](crate::l1_address) of it. At most [`L1_MAX_KEYS`].
    pub key_hashes: Option<Vec<[u8; 32]>>,
    /// How many of the keys must sign.
    pub threshold: Option<u8>,
    /// How long a transfer waits, in seconds.
    pub transfer_delay_seconds: Option<u64>,
    /// How long a change the owner signs alone waits, in seconds.
    pub owner_delay_seconds: Option<u64>,
    /// How long a change the guardian signs alone waits.
    pub recovery_delay: Option<RecoveryDelay>,
    /// The addresses of the watchtowers the account follows. At most
    /// [`L1_MAX_WATCHTOWERS`].
    pub watchtowers: Option<Vec<[u8; 32]>>,
    /// What becomes of the guardian.
    pub guardian: GuardianChange,
}

impl DefinitionChange {
    /// Whether the change names no field but the key hashes and the
    /// threshold: all a recovery may change.
    pub(super) fn names_owner_keys_alone(&self) -> bool {
        // Every field is named, so a field added to the change is one this
        // must place.
        let Self {
            key_hashes: _,
            threshold: _,
            transfer_delay_seconds,
            owner_delay_seconds,
            recovery_delay,
            watchtowers,
            guardian,
        } = self;
        transfer_delay_seconds.is_none()
            && owner_delay_seconds.is_none()
            && recovery_delay.is_none()
            && watchtowers.is_none()
            && *guardian == GuardianChange::Keep
    }

    /// Check everything a change determines by itself.
    pub(super) fn check(&self) -> Result<()> {
        if let Some(keys) = &self.key_hashes {
            check_keys(keys, self.threshold.unwrap_or(1))?;
        } else if let Some(threshold) = self.threshold {
            if !(1..=L1_MAX_KEYS).contains(&usize::from(threshold)) {
                return Err(invalid("key threshold out of range"));
            }
        }
        if let Some(watchtowers) = &self.watchtowers {
            check_watchtowers(watchtowers)?;
        }
        // The smallest compatible missing delays expose every impossible order.
        let transfer = self.transfer_delay_seconds.unwrap_or(0);
        let recovery = self.recovery_delay.unwrap_or(RecoveryDelay::Never);
        if self.guardian == GuardianChange::Clear && recovery != RecoveryDelay::Never {
            return Err(invalid("recovery requires a guardian"));
        }
        check_delays(
            transfer,
            self.owner_delay_seconds.unwrap_or(transfer),
            recovery,
        )
    }

    /// Encode this change without a transaction envelope.
    ///
    /// # Errors
    ///
    /// Rejects impossible thresholds, lists, delay order or guardian settings.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut bytes = Vec::with_capacity(MAX_CHANGE_BYTES);
        self.write(&mut bytes);
        assert!(bytes.len() <= MAX_CHANGE_BYTES);
        Ok(bytes)
    }

    /// Read exactly one canonical change, including the empty cancellation.
    ///
    /// # Errors
    ///
    /// Rejects malformed bytes or any violation of [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CHANGE_BYTES {
            return Err(malformed("oversized definition change"));
        }
        let mut reader = Reader::new(bytes);
        let result = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the change"));
        }
        result.check().map_err(decode_error)?;
        Ok(result)
    }

    /// Appends the encoding. The caller has checked the caps.
    pub(super) fn write(&self, out: &mut Vec<u8>) {
        let number =
            |out: &mut Vec<u8>, seconds: &u64| out.extend_from_slice(&seconds.to_le_bytes());
        write_option(out, self.key_hashes.as_ref(), |out, list| {
            write_hashes(out, list)
        });
        write_option(out, self.threshold.as_ref(), |out, threshold| {
            out.push(*threshold)
        });
        write_option(out, self.transfer_delay_seconds.as_ref(), number);
        write_option(out, self.owner_delay_seconds.as_ref(), number);
        write_option(out, self.recovery_delay.as_ref(), |out, delay| {
            delay.write(out)
        });
        write_option(out, self.watchtowers.as_ref(), |out, list| {
            write_hashes(out, list)
        });
        match &self.guardian {
            GuardianChange::Keep => out.push(GUARDIAN_KEPT),
            GuardianChange::Clear => out.push(GUARDIAN_CLEARED),
            GuardianChange::Set(guardian) => {
                out.push(GUARDIAN_SET);
                out.extend_from_slice(guardian);
            }
        }
    }

    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            key_hashes: reader.option("key hashes", |reader| {
                reader.hashes("key hashes", L1_MAX_KEYS)
            })?,
            threshold: reader.option("threshold", Reader::u8)?,
            transfer_delay_seconds: reader.option("transfer delay", Reader::u64)?,
            owner_delay_seconds: reader.option("owner delay", Reader::u64)?,
            recovery_delay: reader.option("recovery delay", RecoveryDelay::read)?,
            watchtowers: reader.option("watchtowers", |reader| {
                reader.hashes("watchtowers", L1_MAX_WATCHTOWERS)
            })?,
            guardian: match reader.u8()? {
                GUARDIAN_KEPT => GuardianChange::Keep,
                GUARDIAN_CLEARED => GuardianChange::Clear,
                GUARDIAN_SET => GuardianChange::Set(reader.array()?),
                byte => return Err(malformed(format!("guardian change byte {byte}"))),
            },
        })
    }
}

impl RecoveryDelay {
    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        match reader.u8()? {
            RECOVERY_NEVER => Ok(Self::Never),
            RECOVERY_AFTER => reader.u64().map(Self::After),
            byte => Err(malformed(format!("recovery delay byte {byte}"))),
        }
    }

    pub(super) fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::Never => out.push(RECOVERY_NEVER),
            Self::After(seconds) => {
                out.push(RECOVERY_AFTER);
                out.extend_from_slice(&seconds.to_le_bytes());
            }
        }
    }
}
