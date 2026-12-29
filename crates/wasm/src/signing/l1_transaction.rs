//! WASM bindings for the body of a Starknet L1 transaction: its canonical
//! encoding and the hash an account signs (see `krusty_kms::l1_transaction`,
//! which gives the encoding and the rules).
//!
//! A body crosses as a plain object, the `L1TransactionBody` of the
//! TypeScript declarations. Its fields have the names of
//! `krusty_kms::L1TransactionBody` and of the types under it, but for three:
//! an action says which it is in `kind`, an alert's delay is its `level`, and a
//! public key is `{ scheme_tag, public_key }`.
//!
//! - An address, a public key and the metadata are `0x` followed by 64
//!   lowercase hex digits.
//! - The nonce, the price, an amount and a policy's delayed fee cap are
//!   decimal strings, since a `u64` or a `u128` does not fit a JS number. A
//!   string is the integer's one decimal form: digits only, no sign, no
//!   leading zero.
//! - A triplet's position, a token's ID, a threshold, a scheme tag and a delay
//!   are numbers, exact and in range. The one token is `0`, STRK. A delay is its tag on the wire, `0` (none)
//!   to `11` (eight weeks).
//! - An optional field is absent, `undefined` or `null`. Nothing else reads
//!   as absent: the object is read property by property and not through
//!   `JSON.stringify`, so `NaN` or a function is an error and not a field
//!   left out of what is signed.
//! - A field the declarations do not name is refused, so a misspelt optional
//!   field is not dropped either. So is anything that is not plain data: a
//!   class instance, a `bigint`, a number that is not an integer. See
//!   `l1_transaction/reader.rs` for the three things the reading cannot see.
//!
//! The chain ID is not in a body: it is given apart, as its name, to the
//! function that hashes. An encoding and a hash go out as
//! `0x` and lowercase hex. Nothing here takes a secret.

mod reader;
#[cfg(test)]
mod tests;

use super::l1_account::{from_text, to_text};
use krusty_kms::{
    L1AccountPolicy, L1Action, L1ChainId, L1Delay, L1LogicalKey, L1PublicKey, L1Scheme, L1TokenId,
    L1TransactionBody, L1Transfer, L1Triplet,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &'static str = r#"
export interface L1PublicKey { scheme_tag: number; public_key: string }
export interface L1LogicalKey { first: L1PublicKey; second?: L1PublicKey | null }
export interface L1Triplet { guardian_required: boolean; owner_threshold: number; delay: number }
export interface L1AccountPolicy {
  keys: L1LogicalKey[];
  transfer_triplets: L1Triplet[];
  change_config_triplets: L1Triplet[];
  guardian?: string | null;
  watchers: string[];
  threshold_as_guardian?: number | null;
  threshold_as_watcher?: number | null;
  delayed_fee_cap: string;
}
export interface L1Transfer { recipient: string; amount: string }
export type L1Action =
  | { kind: "transfers"; triplet: number; token_id: number; transfers: L1Transfer[] }
  | { kind: "change_policy"; triplet: number; policy: L1AccountPolicy }
  | { kind: "alert"; level: number };
export interface L1TransactionBody {
  sender: string;
  nonce: string;
  price: string;
  action: L1Action;
  metadata?: string | null;
}
"#;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicKey {
    scheme_tag: u8,
    public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    first: PublicKey,
    #[serde(default)]
    second: Option<PublicKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Triplet {
    guardian_required: bool,
    owner_threshold: u8,
    delay: u8,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    keys: Vec<Key>,
    transfer_triplets: Vec<Triplet>,
    change_config_triplets: Vec<Triplet>,
    #[serde(default)]
    guardian: Option<String>,
    watchers: Vec<String>,
    #[serde(default)]
    threshold_as_guardian: Option<u8>,
    #[serde(default)]
    threshold_as_watcher: Option<u8>,
    delayed_fee_cap: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    recipient: String,
    amount: String,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Transfers {
        triplet: u8,
        token_id: u16,
        transfers: Vec<Transfer>,
    },
    ChangePolicy {
        triplet: u8,
        policy: Policy,
    },
    Alert {
        level: u8,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    sender: String,
    nonce: String,
    price: String,
    action: Action,
    #[serde(default)]
    metadata: Option<String>,
}

fn refused(why: impl core::fmt::Display) -> JsValue {
    JsValue::from_str(&format!("Invalid Starknet L1 transaction: {why}"))
}

fn kms_error(error: krusty_kms_common::KmsError) -> JsValue {
    JsValue::from_str(&error.to_string())
}

fn bytes32(text: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = from_text(text).ok_or_else(|| format!("{what} is not 0x and lowercase hex"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{what} is not 32 bytes"))
}

/// The integer whose one decimal form is `text`.
fn integer<T: core::str::FromStr>(text: &str, what: &str) -> Result<T, String> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let canonical = digits && (text == "0" || !text.starts_with('0'));
    canonical
        .then(|| text.parse().ok())
        .flatten()
        .ok_or_else(|| format!("{what} is not a decimal integer in range"))
}

fn delay_in(tag: u8) -> Result<L1Delay, String> {
    L1Delay::from_tag(tag).ok_or_else(|| format!("delay {tag}, not 0 to 11"))
}

fn public_key_in(key: &PublicKey) -> Result<L1PublicKey, String> {
    let tag = key.scheme_tag;
    Ok(L1PublicKey {
        scheme: L1Scheme::from_tag(tag).map_err(|_| format!("unknown scheme tag {tag}"))?,
        bytes: bytes32(&key.public_key, "a public key")?,
    })
}

fn triplets_in(rows: &[Triplet]) -> Result<Vec<L1Triplet>, String> {
    let row = |row: &Triplet| {
        Ok(L1Triplet {
            guardian_required: row.guardian_required,
            owner_threshold: row.owner_threshold,
            delay: delay_in(row.delay)?,
        })
    };
    rows.iter().map(row).collect()
}

fn policy_in(policy: &Policy) -> Result<L1AccountPolicy, String> {
    let key = |key: &Key| {
        Ok(L1LogicalKey {
            first: public_key_in(&key.first)?,
            second: key.second.as_ref().map(public_key_in).transpose()?,
        })
    };
    let guardian = policy.guardian.as_deref();
    let watcher = |watcher: &String| bytes32(watcher, "a watcher");
    Ok(L1AccountPolicy {
        keys: policy.keys.iter().map(key).collect::<Result<_, String>>()?,
        transfer_triplets: triplets_in(&policy.transfer_triplets)?,
        change_config_triplets: triplets_in(&policy.change_config_triplets)?,
        guardian: guardian.map(|g| bytes32(g, "the guardian")).transpose()?,
        watchers: policy
            .watchers
            .iter()
            .map(watcher)
            .collect::<Result<_, _>>()?,
        threshold_as_guardian: policy.threshold_as_guardian,
        threshold_as_watcher: policy.threshold_as_watcher,
        delayed_fee_cap: integer(&policy.delayed_fee_cap, "the delayed fee cap")?,
    })
}

fn action_in(action: &Action) -> Result<L1Action, String> {
    let transfer = |transfer: &Transfer| {
        Ok(L1Transfer {
            recipient: bytes32(&transfer.recipient, "a recipient")?,
            amount: integer(&transfer.amount, "an amount")?,
        })
    };
    Ok(match action {
        Action::Transfers {
            triplet,
            token_id,
            transfers,
        } => L1Action::Transfers {
            triplet: *triplet,
            token_id: L1TokenId::from_number(*token_id)
                .ok_or_else(|| format!("unknown token ID {token_id}"))?,
            transfers: transfers
                .iter()
                .map(transfer)
                .collect::<Result<_, String>>()?,
        },
        Action::ChangePolicy { triplet, policy } => L1Action::ChangePolicy {
            triplet: *triplet,
            policy: policy_in(policy)?,
        },
        Action::Alert { level } => L1Action::Alert(delay_in(*level)?),
    })
}

fn body_in(body: &Body) -> Result<L1TransactionBody, String> {
    let metadata = body.metadata.as_deref();
    Ok(L1TransactionBody {
        sender: bytes32(&body.sender, "the sender")?,
        nonce: integer(&body.nonce, "the nonce")?,
        price: integer(&body.price, "the price")?,
        action: action_in(&body.action)?,
        metadata: metadata.map(|m| bytes32(m, "the metadata")).transpose()?,
    })
}

/// The value of a JS object, read strictly (see [`reader`]).
fn read<T: serde::de::DeserializeOwned + Serialize>(object: &JsValue) -> Result<T, JsValue> {
    let mut budget = reader::MAX_VALUES;
    let given = reader::plain(object, 0, &mut budget).map_err(refused)?;
    let value: T = serde_json::from_value(given.clone()).map_err(refused)?;
    // Serde also reads a struct from an array of its fields in order. What
    // was read, written back, is what was given only if no array stood in.
    let written = serde_json::to_value(&value).map_err(refused)?;
    if without_nulls(written) != without_nulls(given) {
        return Err(refused(
            "not the shape of a body: an array where an object is expected",
        ));
    }
    Ok(value)
}

fn without_nulls(value: Value) -> Value {
    match value {
        Value::Array(items) => items.into_iter().map(without_nulls).collect(),
        Value::Object(fields) => Value::Object(
            fields
                .into_iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(name, value)| (name, without_nulls(value)))
                .collect(),
        ),
        other => other,
    }
}

fn read_body(object: &JsValue) -> Result<L1TransactionBody, JsValue> {
    body_in(&read::<Body>(object)?).map_err(refused)
}

/// The canonical encoding of `body`, which is what its hash covers after
/// the chain ID.
///
/// Throws for an object that is not an `L1TransactionBody` and for a body
/// that breaks a rule of `krusty_kms::l1_transaction`, naming the rule.
#[wasm_bindgen(js_name = "encodeL1TransactionBody")]
pub fn encode_l1_transaction_body(
    #[wasm_bindgen(unchecked_param_type = "L1TransactionBody")] body: JsValue,
) -> Result<String, JsValue> {
    let encoding = read_body(&body)?.encode().map_err(kms_error)?;
    Ok(to_text(&encoding))
}

/// The hash of `body` on the chain `chain_id`, for example
/// `"SNL1_TESTNET"`: 32 bytes, what `authorizeL1Transaction` signs and what
/// that chain knows the transaction by. The same body has another hash on
/// another chain. A node gives its `chain_id` in `spq_getNetwork`.
///
/// Throws as `encodeL1TransactionBody`, and for a chain ID that is not a
/// string of 1 to 32 characters of `A-Z`, `0-9` and `_`. Any such string is
/// taken, so check that it names the chain meant.
#[wasm_bindgen(js_name = "l1TransactionHash")]
pub fn l1_transaction_hash(
    #[wasm_bindgen(unchecked_param_type = "L1TransactionBody")] body: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] chain_id: JsValue,
) -> Result<String, JsValue> {
    let chain_id = reader::short_string(&chain_id).unwrap_or_default();
    let chain_id: L1ChainId = chain_id.parse().map_err(kms_error)?;
    let hash = read_body(&body)?.tx_hash(chain_id).map_err(kms_error)?;
    Ok(to_text(&hash))
}
