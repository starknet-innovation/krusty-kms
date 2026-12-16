//! The public Starknet L1 development network at
//! [669b40a](https://github.com/starkware-libs/starknet-l1/tree/669b40ae36b21ae47023bd763af514fe44862fbe).
//! Pin the network revision in a wallet. Development formats can change
//! even when the version byte stays the same.
//!
//! ```text
//! action body = version (1) || network (u64) || sender (32) || nonce (u64)
//!             || price (u128) || priority (u128) || signer set
//!             || optional declaration || action
//! action      = 0 || count (u32) || count * (recipient (32) || amount (u128))
//!             | 1 || definition change
//!             | 2 || alert level (u8)
//! tx_hash     = BLAKE2s-256(u32le(14) || "SNPQ/ACTION/v0" || action body)
//! transaction = kind (0) || action body || signer set || authorizations
//! ```
//!
//! Integers are little-endian. An optional field starts with 0 for absent
//! or 1 followed by its value. Signer sets are 0 (owner), 1 (both, owner
//! first) or 2 (guardian). [`L1ActionBody::tx_hash`] is the ID a node
//! returns. It commits to the network and roles, excluding signatures.
//!
//! Encoding and decoding reject the same structural errors. A transaction
//! also requires correct signatures, including owner membership in any
//! declaration. Use [`L1NetworkRules`] with trusted account state to check
//! additional network, role and configuration constraints. Nonce freshness,
//! balances, active alerts and pending changes remain the node's decision.

mod change;
mod codec;
mod definition;
mod rules;
mod signed;
mod wallet;

use crate::l1_account::L1_MAX_AUTHORIZATION_BYTES;
pub use change::{L1DefinitionChange, L1GuardianChange, L1RecoveryDelay};
use codec::{hash, invalid, malformed, write_option, Reader};
pub use definition::{L1AccountDeclaration, L1AccountDefinition};
use krusty_kms_common::Result;
pub use rules::L1NetworkRules;
pub use signed::L1Transaction;
pub use wallet::L1_MAX_JSON_BYTES;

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

/// Longest action body, with a declaration and the full transfer list.
pub const L1_MAX_BODY_BYTES: usize =
    84 + definition::MAX_DECLARATION_BYTES + 4 + L1_MAX_TRANSFERS * (32 + 16);
/// Longest signed action, including the kind and repeated signer set.
pub const L1_MAX_TRANSACTION_BYTES: usize = 2 + L1_MAX_BODY_BYTES + 2 * L1_MAX_AUTHORIZATION_BYTES;
const _: () = assert!(change::MAX_CHANGE_BYTES <= 4 + L1_MAX_TRANSFERS * (32 + 16));

/// The version of the format, a body's first byte.
const VERSION: u8 = 1;
/// Domain tag of a body's hash, framed by its length as the network's hash
/// does.
const ACTION_HASH_TAG: &[u8; 14] = b"SNPQ/ACTION/v0";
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
    /// Only a network watchtower can raise an alert. Accounts that follow
    /// this sender wait while the alert lasts.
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
    /// Optional initial definition, bound to this sender at nonce zero.
    pub declaration: Option<L1AccountDeclaration>,
    /// What the transaction does.
    pub action: L1Action,
}

impl L1ActionBody {
    /// Check the body without chain state. A declaration supplies its own
    /// definition. Otherwise use [`L1NetworkRules::check_body`] for stateful checks.
    ///
    /// # Errors
    ///
    /// A structural error, invalid declaration or forbidden signer set.
    pub fn check(&self) -> Result<()> {
        if let Some(declaration) = &self.declaration {
            if self.nonce != 0 || self.sender != declaration.address() {
                return Err(invalid("declaration must match sender at nonce zero"));
            }
            if self.signer_set == L1SignerSet::Guardian {
                return Err(invalid("a recovery cannot declare an account"));
            }
            declaration.definition.check_address(self.sender)?;
            declaration.definition.check_roles(self)?;
        }
        match (&self.action, self.signer_set) {
            (L1Action::ChangeDefinition(change), set) => {
                change.check()?;
                if change.guardian == L1GuardianChange::Set(self.sender)
                    || change
                        .watchtowers
                        .as_ref()
                        .is_some_and(|w| w.contains(&self.sender))
                {
                    return Err(invalid("account names itself as guardian or watchtower"));
                }
                if set == L1SignerSet::Guardian && !change.names_owner_keys_alone() {
                    return Err(invalid("a recovery changes only keys and threshold"));
                }
                if let Some(declaration) = &self.declaration {
                    declaration
                        .definition
                        .with_change(change)?
                        .check_address(self.sender)?;
                }
                Ok(())
            }
            (_, L1SignerSet::Guardian) => Err(invalid("guardian alone signs only a recovery")),
            (L1Action::Alert(level), L1SignerSet::Owner) if *level <= L1_MAX_ALERT_LEVEL => Ok(()),
            (L1Action::Alert(_), _) => Err(invalid("invalid alert level or signer set")),
            (L1Action::Transfers(transfers), _) => check_transfers(transfers),
        }
    }

    /// The body's canonical encoding.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::with_capacity(L1_MAX_BODY_BYTES);
        out.push(VERSION);
        out.extend_from_slice(&self.network.to_le_bytes());
        out.extend_from_slice(&self.sender);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.price.to_le_bytes());
        out.extend_from_slice(&self.priority.to_le_bytes());
        out.push(self.signer_set.byte());
        write_option(&mut out, self.declaration.as_ref(), |out, declaration| {
            declaration.write(out);
        });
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
        assert!(out.len() <= L1_MAX_BODY_BYTES);
        Ok(out)
    }

    /// The body that `bytes` encode: all of them, in canonical form. Takes
    /// untrusted bytes.
    ///
    /// # Errors
    ///
    /// [`krusty_kms_common::KmsError::DeserializationError`] for bytes that are no body's
    /// encoding, or that encode a body that breaks a rule.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > L1_MAX_BODY_BYTES {
            return Err(malformed("oversized body"));
        }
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
            declaration: reader.option("declaration", L1AccountDeclaration::read)?,
            action: read_action(reader)?,
        };
        body.check().map_err(codec::decode_error)?;
        Ok(body)
    }

    /// The transaction's hash: what its signers sign, and what the network
    /// knows it by. It covers the whole body and no signature.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn tx_hash(&self) -> Result<[u8; 32]> {
        Ok(hash(ACTION_HASH_TAG, &self.encode()?))
    }
}

fn check_transfers(transfers: &[L1Transfer]) -> Result<()> {
    if !(1..=L1_MAX_TRANSFERS).contains(&transfers.len()) {
        return Err(invalid("transfer list out of range"));
    }
    let mut total = 0u128;
    for transfer in transfers {
        if transfer.amount == 0 {
            return Err(invalid("transfer amount must be positive"));
        }
        total = total
            .checked_add(transfer.amount)
            .ok_or_else(|| invalid("transfer sum overflow"))?;
    }
    Ok(())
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
