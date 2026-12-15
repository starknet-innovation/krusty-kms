//! A Starknet L1 transaction: its body, the hash an account signs, and the
//! signed bytes a node takes.
//!
//! A transaction is an *action* an account sends: transfers, a change to the
//! account's definition, or an alert. Its body is what the signers approve.
//! [`L1ActionBody::tx_hash`] is the 32-byte hash that
//! [`l1_authorize_tx`](crate::l1_authorize_tx) signs, and the hash the
//! network knows the transaction by.
//!
//! # Encoding
//!
//! The format is the network's `action_v1`. Integers are fixed-width
//! little-endian, a list is a `u32` count then its items, an optional field
//! is one byte (0 absent, 1 present) then the value, and nothing is padded:
//!
//! ```text
//! body    = version (1 byte, 1) || network (u64) || sender (32)
//!        || nonce (u64) || price (u128) || priority (u128)
//!        || signer set (1 byte: 0 owner, 1 both, 2 guardian) || action
//!        || metadata (0 | 1 || 32 bytes)
//! action  = 0 || count (u32) || count * (recipient (32) || amount (u128))
//!         | 1 || definition change
//!         | 2 || alert level (1 byte, 0 to 3)
//! tx_hash = BLAKE2s-256(u32le(17) || "SNPQ/TX/ACTION/v0" || body)
//! ```
//!
//! The network is in the body, so a transaction signed for one network is
//! not valid on another.
//!
//! # What is checked
//!
//! [`L1ActionBody::encode`] and [`L1ActionBody::decode`] hold a body to the
//! same rules, so a body that encodes is one that decodes, and the reverse.
//! These are rules that need no state, which the network applies to every
//! body whoever signs it:
//!
//! - the list caps, and an alert level of at most [`L1_MAX_ALERT_LEVEL`];
//! - transfers name at least one recipient, and each moves a positive
//!   amount;
//! - the guardian alone signs only a recovery: a definition change that
//!   names no field but the key hashes and the threshold;
//! - an alert is not signed with the guardian.
//!
//! Decoding takes untrusted bytes: no input makes it panic, a count is held
//! to its cap before anything is allocated, and trailing bytes are an error.
//!
//! A node also refuses a body whose network is not its own, and a priority
//! above the network's cap for a definition change or an alert. Those need
//! the network's parameters, which this module does not have.
//!
//! Everything that reads the state is the network's to judge: the nonce, the
//! balance, whether the signer set is the one the account's definition asks
//! for, and whether a definition change gives a valid definition.
//!
//! # Signed transaction
//!
//! [`L1Transaction`] is a body with the authorizations of its signer set:
//!
//! ```text
//! transaction = kind (1 byte, 0) || body || signer set (1 byte, the body's)
//!            || owner's authorization, when the set has the owner
//!            || guardian's authorization, when the set has the guardian
//! ```
//!
//! Encoding and decoding one verify each authorization on the body's hash.
//!
//! # Provisional
//!
//! The format tracks the network's reference implementation, the
//! `ledger_core` crate, which is not released and pins no vector for it. Its
//! caps are placeholders there. If the format changes, so does this module.

mod change;
mod codec;
mod signed;

#[cfg(test)]
mod tests;

use ::blake2::{Blake2s256, Digest};
pub use change::{L1DefinitionChange, L1GuardianChange, L1RecoveryDelay};
use codec::{malformed, write_option, Reader};
use krusty_kms_common::{KmsError, Result};
pub use signed::L1Transaction;

/// Bytes of an address, a key hash and a transaction hash.
pub(crate) const L1_HASH_BYTES: usize = 32;
/// Most transfers in one transaction.
pub const L1_MAX_TRANSFERS: usize = 16;
/// Most key hashes in a definition change.
pub const L1_MAX_KEYS: usize = 8;
/// Most watchtowers in a definition change.
pub const L1_MAX_WATCHTOWERS: usize = 8;
/// Highest alert level.
pub const L1_MAX_ALERT_LEVEL: u8 = 3;

/// The version of the format, a body's first byte.
const VERSION: u8 = 1;
/// Domain tag of a body's hash, framed by its length as the network's hash
/// does.
const ACTION_HASH_TAG: &[u8; 17] = b"SNPQ/TX/ACTION/v0";
const ACTION_TRANSFERS: u8 = 0;
const ACTION_CHANGE_DEFINITION: u8 = 1;
const ACTION_ALERT: u8 = 2;

/// Which of an account's signers sign a transaction. It is part of the body,
/// so a signature cannot be added to a transaction or stripped from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L1SignerSet {
    /// The account's own keys.
    Owner,
    /// The account's own keys, and its guardian's.
    Both,
    /// The guardian's keys alone, which sign a recovery and nothing else.
    Guardian,
}

impl L1SignerSet {
    const fn byte(self) -> u8 {
        match self {
            Self::Owner => 0,
            Self::Both => 1,
            Self::Guardian => 2,
        }
    }

    fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Owner),
            1 => Ok(Self::Both),
            2 => Ok(Self::Guardian),
            _ => Err(malformed(format!("signer set byte {byte}"))),
        }
    }
}

/// One transfer of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1Transfer {
    /// The address that is paid.
    pub recipient: [u8; 32],
    /// The amount in base units, above zero.
    pub amount: u128,
}

/// What a transaction does when it executes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L1Action {
    /// Pays the recipients, in order: at least one, and at most
    /// [`L1_MAX_TRANSFERS`].
    Transfers(Vec<L1Transfer>),
    /// Changes some fields of the sender's definition.
    ChangeDefinition(L1DefinitionChange),
    /// Sets the sender's alert level, 0 (none) to [`L1_MAX_ALERT_LEVEL`].
    /// Any account may send one; the accounts that follow the sender as a
    /// watchtower wait while it lasts.
    Alert(u8),
}

/// What an account signs to send an action. See the module documentation for
/// the encoding and the rules a body is held to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1ActionBody {
    /// The id of the network the transaction is for.
    pub network: u64,
    /// The account that pays, and whose nonce the transaction uses.
    pub sender: [u8; 32],
    /// The sender's nonce this transaction expects.
    pub nonce: u64,
    /// The most the transaction pays per unit of gas, in base units.
    pub price: u128,
    /// The most of `price`, per unit of gas, that goes to the block's
    /// producer.
    pub priority: u128,
    /// Who signs.
    pub signer_set: L1SignerSet,
    /// What the transaction does.
    pub action: L1Action,
    /// 32 bytes the sender chooses, or none. The network gives them no
    /// meaning: they are signed with the body and nothing reads them.
    /// `Some` of zeros is not `None`.
    pub metadata: Option<[u8; 32]>,
}

impl L1ActionBody {
    /// The first rule of the module documentation that the body breaks.
    fn broken_rule(&self) -> Option<String> {
        let rule = |why: &str| Some(why.to_string());
        match (&self.action, self.signer_set) {
            (L1Action::ChangeDefinition(change), signer_set) => change.over_cap().or_else(|| {
                (signer_set == L1SignerSet::Guardian && !change.names_owner_keys_alone())
                    .then(|| "a recovery changes only the key hashes and the threshold".into())
            }),
            (_, L1SignerSet::Guardian) => rule("the guardian alone signs only a recovery"),
            (L1Action::Alert(level), _) if *level > L1_MAX_ALERT_LEVEL => {
                rule("an alert level above the highest")
            }
            (L1Action::Alert(_), L1SignerSet::Both) => {
                rule("an alert is not signed with the guardian")
            }
            (L1Action::Alert(_), L1SignerSet::Owner) => None,
            (L1Action::Transfers(transfers), _) if transfers.is_empty() => {
                rule("transfers that name no recipient")
            }
            (L1Action::Transfers(transfers), _) if transfers.len() > L1_MAX_TRANSFERS => {
                rule("more transfers than a transaction holds")
            }
            (L1Action::Transfers(transfers), _) => transfers
                .iter()
                .any(|transfer| transfer.amount == 0)
                .then(|| "a transfer of no amount".into()),
        }
    }

    /// Whether the body keeps the rules the module documentation lists.
    ///
    /// # Errors
    ///
    /// [`KmsError::SerializationError`] naming the first rule broken.
    pub fn check(&self) -> Result<()> {
        match self.broken_rule() {
            None => Ok(()),
            Some(rule) => Err(KmsError::SerializationError(format!(
                "Starknet L1 transaction: {rule}"
            ))),
        }
    }

    /// The body's canonical encoding.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(128);
        out.push(VERSION);
        out.extend_from_slice(&self.network.to_le_bytes());
        out.extend_from_slice(&self.sender);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.price.to_le_bytes());
        out.extend_from_slice(&self.priority.to_le_bytes());
        out.push(self.signer_set.byte());
        match &self.action {
            L1Action::Transfers(transfers) => {
                out.push(ACTION_TRANSFERS);
                out.extend_from_slice(&(transfers.len() as u32).to_le_bytes());
                for transfer in transfers {
                    out.extend_from_slice(&transfer.recipient);
                    out.extend_from_slice(&transfer.amount.to_le_bytes());
                }
            }
            L1Action::ChangeDefinition(change) => {
                out.push(ACTION_CHANGE_DEFINITION);
                change.write(&mut out);
            }
            L1Action::Alert(level) => out.extend_from_slice(&[ACTION_ALERT, *level]),
        }
        write_option(&mut out, self.metadata.as_ref(), |out, metadata| {
            out.extend_from_slice(metadata);
        });
        Ok(out)
    }

    /// The body that `bytes` encode: all of them, in canonical form. Takes
    /// untrusted bytes.
    ///
    /// # Errors
    ///
    /// [`KmsError::DeserializationError`] for bytes that are no body's
    /// encoding, or that encode a body that breaks a rule.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let body = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the body"));
        }
        Ok(body)
    }

    /// The body at the reader, held to the rules.
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let version = reader.u8()?;
        if version != VERSION {
            return Err(malformed(format!("version {version}, not {VERSION}")));
        }
        let body = Self {
            network: reader.u64()?,
            sender: reader.array()?,
            nonce: reader.u64()?,
            price: reader.u128()?,
            priority: reader.u128()?,
            signer_set: L1SignerSet::from_byte(reader.u8()?)?,
            action: read_action(reader)?,
            metadata: reader.option("metadata", Reader::array)?,
        };
        match body.broken_rule() {
            None => Ok(body),
            Some(rule) => Err(malformed(rule)),
        }
    }

    /// The transaction's hash: what its signers sign, and what the network
    /// knows it by. It covers the whole body and no signature.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn tx_hash(&self) -> Result<[u8; 32]> {
        Ok(Blake2s256::new()
            .chain_update((ACTION_HASH_TAG.len() as u32).to_le_bytes())
            .chain_update(ACTION_HASH_TAG)
            .chain_update(self.encode()?)
            .finalize()
            .into())
    }
}

fn read_action(reader: &mut Reader<'_>) -> Result<L1Action> {
    Ok(match reader.u8()? {
        ACTION_TRANSFERS => {
            let count = reader.count("transfers", L1_MAX_TRANSFERS)?;
            let transfer = |_| {
                Ok(L1Transfer {
                    recipient: reader.array()?,
                    amount: reader.u128()?,
                })
            };
            L1Action::Transfers((0..count).map(transfer).collect::<Result<_>>()?)
        }
        ACTION_CHANGE_DEFINITION => L1Action::ChangeDefinition(L1DefinitionChange::read(reader)?),
        ACTION_ALERT => L1Action::Alert(reader.u8()?),
        byte => return Err(malformed(format!("action byte {byte}"))),
    })
}
