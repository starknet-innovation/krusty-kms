//! Browser bindings for the public Starknet L1 devnet. See `docs/l1-wallets.md`.

use crate::numeric_input;
use js_sys::JsString;
use krusty_kms::l1_account::{L1_MAX_AUTHORIZATION_BYTES, L1_MAX_TEXT_BYTES};
use krusty_kms::l1_devnet::{AccountDeclaration, ActionBody, Transaction};
use krusty_kms::l1_devnet::{L1_MAX_BODY_BYTES, L1_MAX_JSON_BYTES};
use krusty_kms::L1Scheme;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn error(message: &str) -> JsValue {
    js_sys::Error::new(message).into()
}

fn number(value: JsValue) -> Result<JsValue, JsValue> {
    if value.as_f64().is_none() {
        return Err(error("Expected an L1 integer"));
    }
    Ok(value)
}

fn scheme(tag: JsValue) -> Result<L1Scheme, JsValue> {
    let tag = numeric_input::u8(number(tag)?, "L1 scheme")?;
    L1Scheme::from_tag(tag).map_err(|_| error("Unknown L1 scheme"))
}

fn index(value: JsValue) -> Result<u32, JsValue> {
    let value = numeric_input::u32(number(value)?, "L1 index")?;
    if value >= 1 << 31 {
        return Err(error("L1 account index must be below 2^31"));
    }
    Ok(value)
}

/// Decode UTF-16 directly into one wiped allocation. A lossy conversion of an
/// unpaired surrogate would silently derive another wallet.
fn secret(value: &JsString) -> Result<Zeroizing<String>, JsValue> {
    if !value.is_string() || value.length() as usize > L1_MAX_TEXT_BYTES {
        return Err(error("Invalid L1 secret string or length"));
    }
    let mut text = Zeroizing::new(String::with_capacity(L1_MAX_TEXT_BYTES));
    for ch in char::decode_utf16(value.iter()) {
        let ch = ch.map_err(|_| error("Malformed L1 Unicode input"))?;
        if text.len() + ch.len_utf8() > L1_MAX_TEXT_BYTES {
            return Err(error("L1 UTF-8 input is too long"));
        }
        text.push(ch);
    }
    Ok(text)
}

fn json(text: &JsString) -> Result<String, JsValue> {
    if !text.is_string() || text.length() as usize > L1_MAX_JSON_BYTES || !text.is_valid_utf16() {
        return Err(error("Invalid L1 wallet JSON input"));
    }
    Ok(String::from(text))
}

fn hex(bytes: &[u8]) -> String {
    let mut text = vec![0; 2 + bytes.len() * 2];
    text[..2].copy_from_slice(b"0x");
    hex::encode_to_slice(bytes, &mut text[2..]).expect("exact hex size");
    String::from_utf8(text).expect("hex is ASCII")
}

fn decode(text: &JsString, min: usize, max: usize) -> Result<Vec<u8>, JsValue> {
    if !text.is_string() {
        return Err(error("Expected an L1 hex string"));
    }
    let len = text.length() as usize;
    if !(2 + 2 * min..=2 + 2 * max).contains(&len) || !len.is_multiple_of(2) {
        return Err(error("Invalid L1 hex length"));
    }
    let text = String::from(text);
    if text.len() != len || !text.starts_with("0x") || text.bytes().any(|c| c.is_ascii_uppercase())
    {
        return Err(error("Expected 0x-prefixed lowercase hex"));
    }
    hex::decode(&text[2..]).map_err(|_| error("Invalid L1 hex"))
}

fn fixed(text: &JsString) -> Result<[u8; 32], JsValue> {
    decode(text, 32, 32)?
        .try_into()
        .map_err(|_| error("Expected 32 bytes"))
}

fn body(text: &JsString) -> Result<ActionBody, JsValue> {
    ActionBody::decode(&decode(text, 1, L1_MAX_BODY_BYTES)?)
        .map_err(|_| error("Invalid L1 action body"))
}

/// Derive the 32-byte public key. Supply null or undefined for no passphrase.
#[wasm_bindgen(js_name = l1PublicKey)]
pub fn l1_public_key(
    #[wasm_bindgen(unchecked_param_type = "string")] mnemonic: JsString,
    #[wasm_bindgen(unchecked_param_type = "string | null | undefined")] passphrase: Option<
        JsString,
    >,
    #[wasm_bindgen(unchecked_param_type = "number")] tag: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
) -> Result<String, JsValue> {
    let (scheme, index) = (scheme(tag)?, index(account_index)?);
    let mnemonic = secret(&mnemonic)?;
    let passphrase = passphrase.as_ref().map(secret).transpose()?;
    let key = krusty_kms::l1_public_key(
        &mnemonic,
        passphrase.as_deref().map(String::as_str),
        scheme,
        index,
    )
    .map_err(|_| error("L1 key derivation failed"))?;
    Ok(hex(&key))
}

/// Compute the key hash and implicit single-key address from a public key.
#[wasm_bindgen(js_name = l1Address)]
pub fn l1_address(
    #[wasm_bindgen(unchecked_param_type = "number")] tag: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] public_key: JsString,
) -> Result<String, JsValue> {
    Ok(hex(&krusty_kms::l1_address(
        scheme(tag)?,
        &fixed(&public_key)?,
    )))
}

/// Compute the address of an initial declaration including its public salt.
#[wasm_bindgen(js_name = l1DeclaredAddress)]
pub fn l1_declared_address(
    #[wasm_bindgen(unchecked_param_type = "string")] declaration_json: JsString,
) -> Result<String, JsValue> {
    let declaration = AccountDeclaration::from_wallet_json(&json(&declaration_json)?)
        .map_err(|_| error("Invalid L1 declaration"))?;
    Ok(hex(&declaration.address()))
}

/// Build a canonical action body from wallet JSON. Wide integers are decimal strings.
#[wasm_bindgen(js_name = l1EncodeBody)]
pub fn l1_encode_body(
    #[wasm_bindgen(unchecked_param_type = "string")] body_json: JsString,
) -> Result<String, JsValue> {
    let bytes = ActionBody::from_wallet_json(&json(&body_json)?)
        .and_then(|body| body.encode())
        .map_err(|_| error("Invalid L1 body request"))?;
    Ok(hex(&bytes))
}

/// Validate and hash canonical action bytes, including the network and signer set.
#[wasm_bindgen(js_name = l1TransactionHash)]
pub fn l1_transaction_hash(
    #[wasm_bindgen(unchecked_param_type = "string")] body_hex: JsString,
) -> Result<String, JsValue> {
    let hash = body(&body_hex)?
        .tx_hash()
        .map_err(|_| error("Invalid L1 action"))?;
    Ok(hex(&hash))
}

/// Sign only a hash computed locally from the transaction the user approved.
#[wasm_bindgen(js_name = authorizeL1Transaction)]
pub fn authorize_l1_transaction(
    #[wasm_bindgen(unchecked_param_type = "string")] mnemonic: JsString,
    #[wasm_bindgen(unchecked_param_type = "string | null | undefined")] passphrase: Option<
        JsString,
    >,
    #[wasm_bindgen(unchecked_param_type = "number")] tag: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] account_index: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string")] hash_hex: JsString,
) -> Result<String, JsValue> {
    let (scheme, index, hash) = (scheme(tag)?, index(account_index)?, fixed(&hash_hex)?);
    let mnemonic = secret(&mnemonic)?;
    let passphrase = passphrase.as_ref().map(secret).transpose()?;
    let auth = krusty_kms::l1_authorize_tx(
        &mnemonic,
        passphrase.as_deref().map(String::as_str),
        scheme,
        index,
        &hash,
    )
    .map_err(|_| error("L1 signing failed"))?;
    Ok(hex(&auth))
}

/// Verify the embedded key's signature. Check its identity against trusted state separately.
#[wasm_bindgen(js_name = verifyL1Authorization)]
pub fn verify_l1_authorization(
    #[wasm_bindgen(unchecked_param_type = "string")] authorization: JsString,
    #[wasm_bindgen(unchecked_param_type = "string")] hash_hex: JsString,
) -> Result<bool, JsValue> {
    let hash = fixed(&hash_hex)?;
    let auth = decode(&authorization, 0, L1_MAX_AUTHORIZATION_BYTES)?;
    krusty_kms::l1_verify_tx(&auth, &hash).map_err(|_| error("Unsupported L1 authorization"))
}

/// Verify the required signatures and return bytes for spq_submitTransaction.
#[wasm_bindgen(js_name = l1EncodeTransaction)]
pub fn l1_encode_transaction(
    #[wasm_bindgen(unchecked_param_type = "string")] body_hex: JsString,
    #[wasm_bindgen(unchecked_param_type = "string | null | undefined")] owner: Option<JsString>,
    #[wasm_bindgen(unchecked_param_type = "string | null | undefined")] guardian: Option<JsString>,
) -> Result<String, JsValue> {
    let authorization = |value: JsString| decode(&value, 1, L1_MAX_AUTHORIZATION_BYTES);
    let transaction = Transaction {
        body: body(&body_hex)?,
        owner: owner.map(authorization).transpose()?,
        guardian: guardian.map(authorization).transpose()?,
    };
    let signed = transaction
        .encode()
        .map_err(|_| error("Invalid L1 transaction"))?;
    Ok(hex(&signed))
}
