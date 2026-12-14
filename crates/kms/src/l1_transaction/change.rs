//! A change to an account's definition: the payload of the second action.

use super::codec::{malformed, write_hashes, write_option, Reader};
use super::{L1_MAX_KEYS, L1_MAX_WATCHTOWERS};
use krusty_kms_common::Result;

const RECOVERY_NEVER: u8 = 0;
const RECOVERY_AFTER: u8 = 1;
const GUARDIAN_KEPT: u8 = 0;
const GUARDIAN_CLEARED: u8 = 1;
const GUARDIAN_SET: u8 = 2;

/// How long the guardian alone waits before it changes the account's keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L1RecoveryDelay {
    /// The guardian alone changes nothing.
    Never,
    /// The guardian alone waits this many seconds of block time.
    After(u64),
}

/// What a definition change does to the account's guardian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum L1GuardianChange {
    /// The guardian stays as it is.
    #[default]
    Keep,
    /// The account has no guardian from the change on.
    Clear,
    /// The account at this address is the guardian from the change on.
    Set([u8; 32]),
}

/// A change to some fields of an account's definition. A field that is `None`
/// does not change, and a list that changes is given whole. The default
/// changes nothing, which the network takes as a request to cancel the
/// account's waiting transfers.
///
/// Only the two list caps are checked here. Whether the change gives a valid
/// definition (key hashes in increasing order, a threshold they can meet,
/// delays the network allows) depends on the definition it applies to, and is
/// the network's to judge.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct L1DefinitionChange {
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
    pub recovery_delay: Option<L1RecoveryDelay>,
    /// The addresses of the watchtowers the account follows. At most
    /// [`L1_MAX_WATCHTOWERS`].
    pub watchtowers: Option<Vec<[u8; 32]>>,
    /// What becomes of the guardian.
    pub guardian: L1GuardianChange,
}

impl L1DefinitionChange {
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
            && *guardian == L1GuardianChange::Keep
    }

    /// The list that is over its cap, if one is.
    pub(super) fn over_cap(&self) -> Option<String> {
        let lists = [
            (&self.key_hashes, "key hashes", L1_MAX_KEYS),
            (&self.watchtowers, "watchtowers", L1_MAX_WATCHTOWERS),
        ];
        lists.into_iter().find_map(|(list, what, cap)| {
            let count = list.as_ref().map_or(0, Vec::len);
            (count > cap).then(|| format!("{count} {what}, above the {cap} allowed"))
        })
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
        write_option(
            out,
            self.recovery_delay.as_ref(),
            |out, delay| match delay {
                L1RecoveryDelay::Never => out.push(RECOVERY_NEVER),
                L1RecoveryDelay::After(seconds) => {
                    out.push(RECOVERY_AFTER);
                    number(out, seconds);
                }
            },
        );
        write_option(out, self.watchtowers.as_ref(), |out, list| {
            write_hashes(out, list)
        });
        match &self.guardian {
            L1GuardianChange::Keep => out.push(GUARDIAN_KEPT),
            L1GuardianChange::Clear => out.push(GUARDIAN_CLEARED),
            L1GuardianChange::Set(guardian) => {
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
            recovery_delay: reader.option("recovery delay", read_recovery_delay)?,
            watchtowers: reader.option("watchtowers", |reader| {
                reader.hashes("watchtowers", L1_MAX_WATCHTOWERS)
            })?,
            guardian: match reader.u8()? {
                GUARDIAN_KEPT => L1GuardianChange::Keep,
                GUARDIAN_CLEARED => L1GuardianChange::Clear,
                GUARDIAN_SET => L1GuardianChange::Set(reader.array()?),
                byte => return Err(malformed(format!("guardian change byte {byte}"))),
            },
        })
    }
}

fn read_recovery_delay(reader: &mut Reader<'_>) -> Result<L1RecoveryDelay> {
    match reader.u8()? {
        RECOVERY_NEVER => Ok(L1RecoveryDelay::Never),
        RECOVERY_AFTER => reader.u64().map(L1RecoveryDelay::After),
        byte => Err(malformed(format!("recovery delay byte {byte}"))),
    }
}
