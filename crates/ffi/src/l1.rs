//! Starknet L1 byte-buffer ABI. Secrets are borrowed UTF-8, never C strings.
//!
//! # Safety
//! The caller owns every buffer for the entire call. Nonempty inputs must be
//! readable and immutable. Outputs must be writable, aligned and disjoint
//! from each other and all inputs. No references escape a call. All lengths
//! are byte counts. See `packages/kms-c/include/kms.h` for limits and queries.

mod buffers;
#[cfg(test)]
mod tests;

use buffers::{bytes, fixed, guard, text, Failure, Output, Result};
use krusty_kms::l1_account::{L1_MAX_AUTHORIZATION_BYTES, L1_MAX_TEXT_BYTES, L1_PUBLIC_KEY_BYTES};
use krusty_kms::l1_devnet::{AccountDeclaration, ActionBody, Transaction};
use krusty_kms::l1_devnet::{L1_MAX_BODY_BYTES, L1_MAX_JSON_BYTES};
use krusty_kms::L1Scheme;

fn scheme(tag: u32) -> Result<L1Scheme> {
    Ok(L1Scheme::from_tag(
        u8::try_from(tag).map_err(|_| Failure::Invalid)?,
    )?)
}

struct Wallet<'a> {
    mnemonic: &'a str,
    passphrase: &'a str,
    scheme: L1Scheme,
    index: u32,
}

/// # Safety
/// Both inputs follow the module's buffer contract for the returned lifetime.
unsafe fn wallet<'a>(
    mnemonic: *const u8,
    mnemonic_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    tag: u32,
    index: u32,
) -> Result<Wallet<'a>> {
    let scheme = scheme(tag)?;
    if index >= 1 << 31 || mnemonic_len == 0 {
        return Err(Failure::Invalid);
    }
    // SAFETY: each pointer is paired with its corresponding length and cap.
    let mnemonic = unsafe { text(mnemonic, mnemonic_len, L1_MAX_TEXT_BYTES)? };
    let passphrase = unsafe { text(passphrase, passphrase_len, L1_MAX_TEXT_BYTES)? };
    Ok(Wallet {
        mnemonic,
        passphrase,
        scheme,
        index,
    })
}

/// Derive a public key for a scheme and account index.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_public_key(
    mnemonic: *const u8,
    mnemonic_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    tag: u32,
    account_index: u32,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let key = wallet(
            mnemonic,
            mnemonic_len,
            passphrase,
            passphrase_len,
            tag,
            account_index,
        )?;
        output.generate(L1_PUBLIC_KEY_BYTES, || {
            Ok(krusty_kms::l1_public_key(
                key.mnemonic,
                Some(key.passphrase),
                key.scheme,
                key.index,
            )?)
        })
    })
}

/// Return the implicit account address for a raw 32-byte public key.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_address(
    tag: u32,
    public_key: *const u8,
    public_key_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let key = fixed(public_key, public_key_len)?;
        output.copy(&krusty_kms::l1_address(scheme(tag)?, key))
    })
}

/// Return the address of a complete initial declaration including its salt.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_declared_address(
    json: *const u8,
    json_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let request = text(json, json_len, L1_MAX_JSON_BYTES)?;
        let declaration =
            AccountDeclaration::from_wallet_json(request).map_err(|_| Failure::Json)?;
        output.copy(&declaration.address())
    })
}

/// Convert a wallet JSON request into canonical action bytes.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_encode_body(
    json: *const u8,
    json_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let request = text(json, json_len, L1_MAX_JSON_BYTES)?;
        let body = ActionBody::from_wallet_json(request).map_err(|_| Failure::Json)?;
        output.copy(&body.encode()?)
    })
}

/// Validate and hash one canonical action body.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_transaction_hash(
    body: *const u8,
    body_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let body = ActionBody::decode(bytes(body, body_len, L1_MAX_BODY_BYTES)?)?;
        output.copy(&body.tx_hash()?)
    })
}

/// Sign a locally computed 32-byte action hash. A size query skips the KDF.
#[no_mangle]
pub unsafe extern "C" fn kms_authorize_l1_transaction(
    mnemonic: *const u8,
    mnemonic_len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    tag: u32,
    account_index: u32,
    hash: *const u8,
    hash_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let digest = fixed(hash, hash_len)?;
        let key = wallet(
            mnemonic,
            mnemonic_len,
            passphrase,
            passphrase_len,
            tag,
            account_index,
        )?;
        output.generate(key.scheme.authorization_bytes(), || {
            Ok(krusty_kms::l1_authorize_tx(
                key.mnemonic,
                Some(key.passphrase),
                key.scheme,
                key.index,
                digest,
            )?)
        })
    })
}

/// Require both KMS_OK and out_valid == 1. The key is supplied by the authorization.
#[no_mangle]
pub unsafe extern "C" fn kms_verify_l1_authorization(
    authorization: *const u8,
    authorization_len: usize,
    hash: *const u8,
    hash_len: usize,
    out_valid: *mut u8,
) -> i32 {
    // SAFETY: valid is a disjoint one-byte output. Clear it before parsing.
    guard(|| unsafe {
        if out_valid.is_null() {
            return Err(Failure::Null);
        }
        out_valid.write(0);
        let digest = fixed(hash, hash_len)?;
        let authorization = bytes(authorization, authorization_len, L1_MAX_AUTHORIZATION_BYTES)?;
        let valid = krusty_kms::l1_verify_tx(authorization, digest)?;
        out_valid.write(u8::from(valid));
        Ok(())
    })
}

/// Verify and assemble the signed bytes accepted by spq_submitTransaction.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_encode_transaction(
    body: *const u8,
    body_len: usize,
    owner: *const u8,
    owner_len: usize,
    guardian: *const u8,
    guardian_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    // SAFETY: the caller meets the module's input and output contracts.
    guard(|| unsafe {
        let output = Output::new(out, out_len, out_written)?;
        let body = ActionBody::decode(bytes(body, body_len, L1_MAX_BODY_BYTES)?)?;
        let owner = bytes(owner, owner_len, L1_MAX_AUTHORIZATION_BYTES)?;
        let guardian = bytes(guardian, guardian_len, L1_MAX_AUTHORIZATION_BYTES)?;
        let tx = Transaction {
            body,
            owner: (!owner.is_empty()).then(|| owner.to_vec()),
            guardian: (!guardian.is_empty()).then(|| guardian.to_vec()),
        };
        output.copy(&tx.encode()?)
    })
}
