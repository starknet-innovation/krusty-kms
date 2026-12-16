//! A lossless input schema shared by the browser and native bindings.
//! Deserialize into the same checked definitions and actions used by Rust.

mod fields;

use super::codec::malformed;
use super::{
    L1AccountDeclaration, L1AccountDefinition, L1Action, L1ActionBody, L1DefinitionChange,
    L1GuardianChange, L1RecoveryDelay, L1SignerSet, L1Transfer, L1_MAX_KEYS, L1_MAX_TRANSFERS,
    L1_MAX_WATCHTOWERS,
};
use fields::{decimal, present, Address, List, Object};
use krusty_kms_common::Result;
use serde::{de::DeserializeOwned, Deserialize};

/// Maximum UTF-8 input length of one wallet JSON request. Includes whitespace.
/// The maximal public declaration and 16 transfers fit in half this space when compact.
pub const L1_MAX_JSON_BYTES: usize = 8192;

fn parse<T: DeserializeOwned>(text: &str) -> Result<T> {
    if text.len() > L1_MAX_JSON_BYTES {
        return Err(malformed("oversized wallet JSON"));
    }
    serde_json::from_str::<Object<T>>(text)
        .map(|obj| obj.0)
        .map_err(|_| malformed("invalid wallet JSON"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    key_hashes: List<Address, L1_MAX_KEYS>,
    threshold: u8,
    transfer_delay_seconds: u64,
    owner_delay_seconds: u64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    recovery_delay_seconds: Option<u64>,
    watchtowers: List<Address, L1_MAX_WATCHTOWERS>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    guardian: Option<Address>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    definition: Object<Definition>,
    salt: Address,
}

fn recovery(seconds: Option<u64>) -> L1RecoveryDelay {
    seconds.map_or(L1RecoveryDelay::Never, L1RecoveryDelay::After)
}

impl Declaration {
    fn checked(self) -> Result<L1AccountDeclaration> {
        let def = self.definition.0;
        let definition = L1AccountDefinition::new(
            def.key_hashes.addresses(),
            def.threshold,
            def.transfer_delay_seconds,
            def.owner_delay_seconds,
            recovery(def.recovery_delay_seconds),
            def.watchtowers.addresses(),
            def.guardian.map(|address| address.0),
        )?;
        Ok(L1AccountDeclaration {
            definition,
            salt: self.salt.0,
        })
    }
}

impl L1AccountDeclaration {
    /// Parse a wallet declaration with `definition` and `salt`. The definition
    /// requires all seven fields, including nullable `recovery_delay_seconds` and
    /// `guardian`. See the schema in `docs/l1-wallets.md`.
    ///
    /// # Errors
    ///
    /// Malformed, ambiguous or oversized input, or an invalid definition.
    pub fn from_wallet_json(text: &str) -> Result<Self> {
        parse::<Declaration>(text)?.checked()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    #[serde(default, deserialize_with = "present")]
    key_hashes: Option<List<Address, L1_MAX_KEYS>>,
    #[serde(default, deserialize_with = "present")]
    threshold: Option<u8>,
    #[serde(default, deserialize_with = "present")]
    transfer_delay_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    owner_delay_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    recovery_delay_seconds: Option<Option<u64>>,
    #[serde(default, deserialize_with = "present")]
    watchtowers: Option<List<Address, L1_MAX_WATCHTOWERS>>,
    #[serde(default, deserialize_with = "present")]
    guardian: Option<Option<Address>>,
}

impl From<Change> for L1DefinitionChange {
    fn from(change: Change) -> Self {
        Self {
            key_hashes: change.key_hashes.map(List::addresses),
            threshold: change.threshold,
            transfer_delay_seconds: change.transfer_delay_seconds,
            owner_delay_seconds: change.owner_delay_seconds,
            recovery_delay: change.recovery_delay_seconds.map(recovery),
            watchtowers: change.watchtowers.map(List::addresses),
            guardian: match change.guardian {
                None => L1GuardianChange::Keep,
                Some(None) => L1GuardianChange::Clear,
                Some(Some(address)) => L1GuardianChange::Set(address.0),
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    recipient: Address,
    #[serde(deserialize_with = "decimal")]
    amount: u128,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Transfers(List<Object<Transfer>, L1_MAX_TRANSFERS>),
    ChangeDefinition(Object<Change>),
    Alert(u8),
}

impl From<Action> for L1Action {
    fn from(value: Action) -> Self {
        match value {
            Action::Transfers(list) => Self::Transfers(
                list.0
                    .into_iter()
                    .map(|Object(item)| L1Transfer {
                        recipient: item.recipient.0,
                        amount: item.amount,
                    })
                    .collect(),
            ),
            Action::ChangeDefinition(Object(change)) => Self::ChangeDefinition(change.into()),
            Action::Alert(level) => Self::Alert(level),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(deserialize_with = "decimal")]
    network: u64,
    sender: Address,
    #[serde(deserialize_with = "decimal")]
    nonce: u64,
    #[serde(deserialize_with = "decimal")]
    price: u128,
    #[serde(deserialize_with = "decimal")]
    priority: u128,
    signer_set: String,
    #[serde(default, deserialize_with = "present")]
    declaration: Option<Object<Declaration>>,
    action: Action,
}

impl L1ActionBody {
    /// Build a checked body from wallet JSON. Use canonical unsigned decimal
    /// strings for `network`, `nonce`, `price`, `priority` and `amount`. Addresses,
    /// key hashes and salts are `0x` plus 64 lowercase hex digits. The action
    /// has exactly one key, `transfers`, `change_definition` or `alert`.
    /// See `docs/l1-wallets.md` for examples and the full schema.
    ///
    /// # Errors
    ///
    /// Malformed, ambiguous or oversized input, or any violation of [`Self::check`].
    pub fn from_wallet_json(text: &str) -> Result<Self> {
        let input: Body = parse(text)?;
        let body = Self {
            network: input.network,
            sender: input.sender.0,
            nonce: input.nonce,
            price: input.price,
            priority: input.priority,
            signer_set: match input.signer_set.as_str() {
                "owner" => L1SignerSet::Owner,
                "both" => L1SignerSet::Both,
                "guardian" => L1SignerSet::Guardian,
                _ => return Err(malformed("invalid signer set")),
            },
            declaration: input.declaration.map(|Object(d)| d.checked()).transpose()?,
            action: input.action.into(),
        };
        body.check()?;
        Ok(body)
    }
}
