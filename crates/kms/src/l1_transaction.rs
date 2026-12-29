//! A Starknet L1 transaction: its body, the hash an account signs, and the
//! signed bytes a node takes.
//!
//! A transaction is an *action* an account sends: transfers, a new policy
//! for the account, or an alert. Its body is what the signers approve.
//! [`L1TransactionBody::tx_hash`] is the 32-byte hash that
//! [`l1_authorize_tx`](crate::l1_authorize_tx) signs, and the hash the
//! network knows the transaction by.
//!
//! # Encoding
//!
//! Integers are fixed-width little-endian, a list is a one-byte count then
//! its items, an optional field is one byte (0 absent, 1 present) then the
//! value, and nothing is padded. The metadata alone is preceded by its length:
//!
//! ```text
//! body    = version (1 byte, 1) || flags (1 byte, 0) || sender (32)
//!        || nonce (u64) || price (u128) || action
//!        || metadata length (u16, 0 or 32) || metadata
//! action  = 0 || triplet (1 byte) || token ID (u16, 0)
//!             || count || count * (recipient (32) || amount (u128))
//!         | 1 || triplet (1 byte) || policy
//!         | 2 || alert level (a delay)
//! policy  = count || count * key
//!        || count || count * triplet row      (for transfers)
//!        || count || count * triplet row      (for policy changes)
//!        || guardian (0 | 1 || address (32))
//!        || count || count * watcher address (32)
//!        || threshold as guardian (0 | 1 || 1 byte)
//!        || threshold as watcher (0 | 1 || 1 byte)
//!        || delayed fee cap (u128)
//! key     = 1 || public key | 2 || public key || public key
//! public key  = scheme tag (1 byte, 1 to 4) || 32 bytes
//! triplet row = guardian required (0 | 1) || owner threshold (1 byte) || delay
//! delay   = 1 byte, 0 to 11
//! tx_hash = BLAKE2s-256(u32le(10) || "SNPQ/TX/v0" || chain ID (32) || body)
//! ```
//!
//! The flags are reserved, and a node refuses any that is set. They are not a
//! field of [`L1TransactionBody`], as there is nothing to choose.
//!
//! The chain ID is a name padded with zeros ([`L1ChainId`]). It is in the
//! hash and not in the body, so a signature for one chain is not valid on
//! another, but the body's bytes do not say which chain they are for: the
//! caller gives it to [`L1TransactionBody::tx_hash`].
//!
//! # What is checked
//!
//! [`L1TransactionBody::encode`] and [`L1TransactionBody::decode`] hold a body
//! to the same rules, so a body that encodes is one that decodes, and the reverse.
//! These are rules that need no state and no parameter of the network:
//!
//! - a transfer or a policy change names a triplet below [`L1_MAX_TRIPLETS`];
//! - transfers name at most [`L1_MAX_TRANSFERS`], and may name none. Each
//!   moves a positive amount, pays someone else, and the recipients increase;
//! - an alert's level is zero or from two hours to two weeks;
//! - a policy keeps the rules of [`L1AccountPolicy`] and [`L1LogicalKey`],
//!   and a guardian threshold is at most [`L1_MAX_GUARDIAN_SIGNATURES`].
//!
//! Decoding takes untrusted bytes: no input makes it panic, a count is held
//! to its cap before anything is allocated, and trailing bytes are an error.
//!
//! A node also refuses a price outside the bounds the network sets (an alert
//! has no upper bound). That needs the network's parameters, which this
//! module does not have.
//!
//! Everything that reads the state is the network's to judge: the nonce, the
//! balance, whether the account's policy has a triplet at the position
//! named, and whether the signatures meet it.
//!
//! # Signed transaction
//!
//! [`L1SignedTransaction`] is a body followed by two lists of authorizations,
//! the sender's then the guardian's. Its documentation gives the layout
//! and the rules.
//!
//! # Provisional
//!
//! The format tracks the network's reference implementation, the
//! `starknet-pq-ledger-core` crate, which is not released. The version byte
//! is still 1. The hash tag is `SNPQ/TX/v0`. If the format changes again, so
//! does this module.

mod chain_id;
mod codec;
mod policy;
mod signed;
mod transfer;
mod triplet;

#[cfg(test)]
mod tests;

pub use chain_id::L1ChainId;
use codec::{malformed, Reader};
use krusty_kms_common::{KmsError, Result};
pub use policy::{L1AccountPolicy, L1LogicalKey, L1PublicKey};
pub use signed::L1SignedTransaction;
pub use transfer::{L1TokenId, L1Transfer};
pub use triplet::{L1Delay, L1Triplet};

/// Bytes of an address and a transaction hash.
pub(crate) const L1_HASH_BYTES: usize = 32;
/// Most transfers in one transaction.
pub const L1_MAX_TRANSFERS: usize = 16;
/// Most keys in a policy, and most authorizations in the sender's list.
pub const L1_MAX_LOGICAL_KEYS: usize = 12;
/// Most authorizations in the guardian's list, and the highest guardian
/// threshold a policy may set. A guardian may hold more keys than this and
/// still signs with at most this many of them.
pub const L1_MAX_GUARDIAN_SIGNATURES: usize = 6;
/// Most triplets a policy lists for transfers, and for policy changes.
pub const L1_MAX_TRIPLETS: usize = 6;
/// Most watchers in a policy.
pub const L1_MAX_WATCHERS: usize = 6;
/// The [`delayed_fee_cap`](L1AccountPolicy::delayed_fee_cap) the network's
/// reference implementation gives a policy whose owner chose none: 10,000
/// STRK, in base units.
pub const L1_DEFAULT_DELAYED_FEE_CAP: u128 = 10_000 * 10u128.pow(18);

/// The version of the format, a body's first byte.
const VERSION: u8 = 1;
/// The flags after the version, all reserved.
const FLAGS: u8 = 0;
/// Bytes of a body's metadata, when it has any.
const METADATA_BYTES: u16 = 32;
/// Domain tag of a body's hash, framed by its length as the network's hash
/// does.
const TX_HASH_TAG: &[u8; 10] = b"SNPQ/TX/v0";
const ACTION_TRANSFERS: u8 = 0;
const ACTION_CHANGE_POLICY: u8 = 1;
const ACTION_ALERT: u8 = 2;

/// What a transaction does when it executes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L1Action {
    /// Pays the recipients, in order.
    Transfers {
        /// The position, in the transfer triplets of the sender's policy, of
        /// the one the signers meet. It is signed, so the signatures cannot
        /// be counted against another.
        triplet: u8,
        /// The token that every recipient is paid in. It is signed too, also
        /// when there is no recipient.
        token_id: L1TokenId,
        /// At most [`L1_MAX_TRANSFERS`], and possibly none, by strictly
        /// increasing recipient, none of them the sender.
        transfers: Vec<L1Transfer>,
    },
    /// Replaces the sender's policy.
    ChangePolicy {
        /// The position of the triplet the signers meet, in the policy
        /// change triplets of the policy in force.
        triplet: u8,
        /// The whole new policy.
        policy: L1AccountPolicy,
    },
    /// Sets the sender's alert level. The accounts that name the sender as a
    /// watcher wait at least this long. [`L1Delay::Zero`] clears it.
    Alert(L1Delay),
}

/// What an account signs to send an action. See the module documentation for
/// the encoding and the rules a body is held to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1TransactionBody {
    /// The account that pays, and whose nonce the transaction uses.
    pub sender: [u8; 32],
    /// The sender's nonce this transaction expects.
    pub nonce: u64,
    /// What the transaction pays per unit of gas, in base units. It pays
    /// this price, not a price up to it.
    pub price: u128,
    /// What the transaction does.
    pub action: L1Action,
    /// 32 bytes the sender chooses, or none. The network gives them no
    /// meaning: they are signed with the body and nothing reads them.
    /// `Some` of zeros is not `None`.
    pub metadata: Option<[u8; 32]>,
}

/// The rule a triplet position breaks if no policy has that many triplets.
fn triplet_out_of_range(triplet: u8) -> Option<String> {
    (usize::from(triplet) >= L1_MAX_TRIPLETS)
        .then(|| format!("triplet {triplet}, at or above the {L1_MAX_TRIPLETS} a policy holds"))
}

/// The first rule that `action`, sent by `sender`, breaks.
fn action_broken_rule(sender: &[u8; 32], action: &L1Action) -> Option<String> {
    match action {
        L1Action::Transfers {
            triplet, transfers, ..
        } => triplet_out_of_range(*triplet).or_else(|| transfer::broken_rule(sender, transfers)),
        L1Action::ChangePolicy { triplet, policy } => {
            triplet_out_of_range(*triplet).or_else(|| policy.broken_rule(sender))
        }
        L1Action::Alert(level) => (!level.is_alert_level())
            .then(|| "an alert level that is not zero or two hours to two weeks".into()),
    }
}

/// The error of a body to encode that breaks `rule`, if it breaks one.
fn unbroken(rule: Option<String>) -> Result<()> {
    match rule {
        None => Ok(()),
        Some(rule) => Err(KmsError::SerializationError(format!(
            "Starknet L1 transaction: {rule}"
        ))),
    }
}

impl L1TransactionBody {
    /// The first rule of the module documentation that the body breaks.
    fn broken_rule(&self) -> Option<String> {
        action_broken_rule(&self.sender, &self.action)
    }

    /// Whether the body keeps the rules the module documentation lists.
    ///
    /// # Errors
    ///
    /// [`KmsError::SerializationError`] naming the first rule broken.
    pub fn check(&self) -> Result<()> {
        unbroken(self.broken_rule())
    }

    /// The body's canonical encoding. The chain ID is not part of it.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        Ok(self.write())
    }

    /// The encoding, whatever rule the body breaks. A list longer than 255
    /// items would not be written whole: [`Self::encode`] checks first.
    fn write(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&[VERSION, FLAGS]);
        out.extend_from_slice(&self.sender);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.price.to_le_bytes());
        match &self.action {
            L1Action::Transfers {
                triplet,
                token_id,
                transfers,
            } => {
                out.extend_from_slice(&[ACTION_TRANSFERS, *triplet]);
                out.extend_from_slice(&token_id.number().to_le_bytes());
                transfer::write(&mut out, transfers);
            }
            L1Action::ChangePolicy { triplet, policy } => {
                out.extend_from_slice(&[ACTION_CHANGE_POLICY, *triplet]);
                policy.write(&mut out);
            }
            L1Action::Alert(level) => out.extend_from_slice(&[ACTION_ALERT, level.tag()]),
        }
        match &self.metadata {
            None => out.extend_from_slice(&0u16.to_le_bytes()),
            Some(metadata) => {
                out.extend_from_slice(&METADATA_BYTES.to_le_bytes());
                out.extend_from_slice(metadata);
            }
        }
        out
    }

    /// The body that `bytes` encode: all of them, in canonical form. Takes
    /// untrusted bytes. The bytes do not say which chain the body is for.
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
        match reader.u8()? {
            VERSION => {}
            version => return Err(malformed(format!("version {version}, not {VERSION}"))),
        }
        match reader.u8()? {
            FLAGS => {}
            flags => return Err(malformed(format!("flags {flags}, all of them reserved"))),
        }
        let body = Self {
            sender: reader.array()?,
            nonce: reader.u64()?,
            price: reader.u128()?,
            action: read_action(reader)?,
            metadata: match reader.u16()? {
                0 => None,
                METADATA_BYTES => Some(reader.array()?),
                length => return Err(malformed(format!("metadata of {length} bytes"))),
            },
        };
        match body.broken_rule() {
            None => Ok(body),
            Some(rule) => Err(malformed(rule)),
        }
    }

    /// The transaction's hash on the chain `chain_id`: what its signers sign,
    /// and what that chain knows it by. It covers the chain ID and the whole
    /// body, and no signature.
    ///
    /// The same body has another hash on another chain, so a wallet must pass
    /// the ID of the chain it sends to.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn tx_hash(&self, chain_id: L1ChainId) -> Result<[u8; 32]> {
        Ok(chain_id.hash_of_encoding(&self.encode()?))
    }
}

fn read_action(reader: &mut Reader<'_>) -> Result<L1Action> {
    Ok(match reader.u8()? {
        ACTION_TRANSFERS => L1Action::Transfers {
            triplet: reader.u8()?,
            token_id: L1TokenId::read(reader)?,
            transfers: transfer::read(reader)?,
        },
        ACTION_CHANGE_POLICY => L1Action::ChangePolicy {
            triplet: reader.u8()?,
            policy: L1AccountPolicy::read(reader)?,
        },
        ACTION_ALERT => L1Action::Alert(L1Delay::read(reader)?),
        byte => return Err(malformed(format!("action byte {byte}"))),
    })
}
