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
//! value, and nothing is padded:
//!
//! ```text
//! body    = version (1 byte, 1) || sender (32) || nonce (u64)
//!        || price (u128) || action
//!        || metadata (0 | 1 || 32 bytes)
//! action  = 0 || triplet (1 byte) || count || count * (recipient (32) || amount (u128))
//!         | 1 || triplet (1 byte) || policy
//!         | 2 || alert level (a delay)
//! policy  = count || count * key
//!        || count || count * triplet row      (for transfers)
//!        || count || count * triplet row      (for policy changes)
//!        || guardian (0 | 1 || address (32))
//!        || count || count * watcher address (32)
//!        || threshold as guardian (0 | 1 || 1 byte)
//!        || threshold as watcher (0 | 1 || 1 byte)
//! key     = 1 || public key | 2 || public key || public key
//! public key  = scheme tag (1 byte, 1 to 4) || 32 bytes
//! triplet row = guardian required (0 | 1) || owner threshold (1 byte) || delay
//! delay   = 1 byte, 0 to 11
//! tx_hash = BLAKE2s-256(u32le(10) || "SNPQ/TX/v0" || network (u64) || body)
//! ```
//!
//! The network's id is not in the body. It is in the hash, so a signature
//! for one network is not valid on another, but the body's bytes do not say
//! which network they are for: the caller gives it to
//! [`L1TransactionBody::tx_hash`].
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
//! A node also refuses a policy with a key none of whose schemes the network
//! has enabled, and a price outside the bounds the network sets (an alert
//! has no upper bound). Those need the network's parameters, which this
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
//! # The format of 4.3.0
//!
//! Krusty 4.3.0 released this body with a `priority` after the price, which
//! the network has since dropped. Its types, `L1ActionBody` and
//! `L1Transaction`, still read and write that format and are deprecated: a
//! node reads the format above and not theirs. Both formats have the same
//! version byte and hash tag, so nothing in the bytes tells them apart.
//!
//! # Provisional
//!
//! The format tracks the network's reference implementation, the
//! `starknet-pq-ledger-core` crate, which is not released. The version byte
//! is still 1. The hash tag is `SNPQ/TX/v0`. If the format changes again, so does this
//! module.

mod codec;
mod policy;
mod signed;
mod triplet;
mod with_priority;

#[cfg(test)]
mod tests;

use ::blake2::{Blake2s256, Digest};
use codec::{malformed, over_cap, write_list, write_option, Reader};
use krusty_kms_common::{KmsError, Result};
pub use policy::{L1AccountPolicy, L1LogicalKey, L1PublicKey};
pub use signed::L1SignedTransaction;
pub use triplet::{L1Delay, L1Triplet};
#[allow(deprecated)]
pub use with_priority::{L1ActionBody, L1Transaction};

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

/// The version of the format, a body's first byte.
const VERSION: u8 = 1;
/// Domain tag of a body's hash, framed by its length as the network's hash
/// does.
const TX_HASH_TAG: &[u8; 10] = b"SNPQ/TX/v0";
const ACTION_TRANSFERS: u8 = 0;
const ACTION_CHANGE_POLICY: u8 = 1;
const ACTION_ALERT: u8 = 2;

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
    /// Pays the recipients, in order.
    Transfers {
        /// The position, in the transfer triplets of the sender's policy, of
        /// the one the signers meet. It is signed, so the signatures cannot
        /// be counted against another.
        triplet: u8,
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

/// The first rule the transfers of `sender` break.
fn transfers_broken_rule(sender: &[u8; 32], transfers: &[L1Transfer]) -> Option<String> {
    if let Some(rule) = over_cap(transfers.len(), "transfers", L1_MAX_TRANSFERS) {
        return Some(rule);
    }
    if transfers.iter().any(|transfer| transfer.amount == 0) {
        return Some("a transfer of no amount".into());
    }
    if transfers
        .iter()
        .any(|transfer| transfer.recipient == *sender)
    {
        return Some("a transfer to the sender".into());
    }
    transfers
        .windows(2)
        .any(|pair| pair[0].recipient >= pair[1].recipient)
        .then(|| "recipients that do not strictly increase".into())
}

/// The first rule that `action`, sent by `sender`, breaks.
fn action_broken_rule(sender: &[u8; 32], action: &L1Action) -> Option<String> {
    match action {
        L1Action::Transfers { triplet, transfers } => {
            triplet_out_of_range(*triplet).or_else(|| transfers_broken_rule(sender, transfers))
        }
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

/// The encoding of a body with these fields, whatever rule it breaks.
/// `prices` is the price alone, or in the format of 4.3.0 the price and the
/// priority. A list longer than 255 items would not be written whole.
fn write_body(
    sender: &[u8; 32],
    nonce: u64,
    prices: &[u128],
    action: &L1Action,
    metadata: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.push(VERSION);
    out.extend_from_slice(sender);
    out.extend_from_slice(&nonce.to_le_bytes());
    for price in prices {
        out.extend_from_slice(&price.to_le_bytes());
    }
    match action {
        L1Action::Transfers { triplet, transfers } => {
            out.extend_from_slice(&[ACTION_TRANSFERS, *triplet]);
            write_list(&mut out, transfers, |out, transfer| {
                out.extend_from_slice(&transfer.recipient);
                out.extend_from_slice(&transfer.amount.to_le_bytes());
            });
        }
        L1Action::ChangePolicy { triplet, policy } => {
            out.extend_from_slice(&[ACTION_CHANGE_POLICY, *triplet]);
            policy.write(&mut out);
        }
        L1Action::Alert(level) => out.extend_from_slice(&[ACTION_ALERT, level.tag()]),
    }
    write_option(&mut out, metadata, |out, metadata| {
        out.extend_from_slice(metadata);
    });
    out
}

/// Reads the version byte, which must be [`VERSION`].
fn read_version(reader: &mut Reader<'_>) -> Result<()> {
    match reader.u8()? {
        VERSION => Ok(()),
        version => Err(malformed(format!("version {version}, not {VERSION}"))),
    }
}

/// The hash, on the network with the id `network`, of the body with that
/// encoding.
fn hash_of_encoding(network: u64, encoding: &[u8]) -> [u8; 32] {
    Blake2s256::new()
        .chain_update((TX_HASH_TAG.len() as u32).to_le_bytes())
        .chain_update(TX_HASH_TAG)
        .chain_update(network.to_le_bytes())
        .chain_update(encoding)
        .finalize()
        .into()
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

    /// The body's canonical encoding. The network's id is not part of it.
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
        write_body(
            &self.sender,
            self.nonce,
            &[self.price],
            &self.action,
            self.metadata.as_ref(),
        )
    }

    /// The body that `bytes` encode: all of them, in canonical form. Takes
    /// untrusted bytes. The bytes do not say which network the body is for.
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
        read_version(reader)?;
        let body = Self {
            sender: reader.array()?,
            nonce: reader.u64()?,
            price: reader.u128()?,
            action: read_action(reader)?,
            metadata: reader.option("metadata", Reader::array)?,
        };
        match body.broken_rule() {
            None => Ok(body),
            Some(rule) => Err(malformed(rule)),
        }
    }

    /// The transaction's hash on the network with the id `network`: what its
    /// signers sign, and what that network knows it by. It covers the
    /// network's id and the whole body, and no signature.
    ///
    /// The same body has another hash on another network, so a wallet must
    /// pass the id of the network it sends to.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn tx_hash(&self, network: u64) -> Result<[u8; 32]> {
        Ok(hash_of_encoding(network, &self.encode()?))
    }
}

fn read_action(reader: &mut Reader<'_>) -> Result<L1Action> {
    Ok(match reader.u8()? {
        ACTION_TRANSFERS => L1Action::Transfers {
            triplet: reader.u8()?,
            transfers: reader.list("transfers", L1_MAX_TRANSFERS, |reader| {
                Ok(L1Transfer {
                    recipient: reader.array()?,
                    amount: reader.u128()?,
                })
            })?,
        },
        ACTION_CHANGE_POLICY => L1Action::ChangePolicy {
            triplet: reader.u8()?,
            policy: L1AccountPolicy::read(reader)?,
        },
        ACTION_ALERT => L1Action::Alert(L1Delay::read(reader)?),
        byte => return Err(malformed(format!("action byte {byte}"))),
    })
}
