//! Starknet L1 keys, addresses and transaction authorizations (see
//! `krusty_kms::l1_account`).
//!
//! `scheme_tag` is the scheme's tag on the wire: `1` for SLH-DSA-SHA2-128s,
//! `2` for SLH-BLAKE2s-128s, `3` for SLH-BLAKE2s-128f, `4` for
//! SLH-DSA-SHA2-128f. A public key, an address and a transaction hash are 32
//! bytes. An authorization is the scheme tag, the public key and the
//! signature: [`kms_l1_authorization_len`] gives its length for a scheme.
//!
//! The mnemonic and the passphrase are read in place from the caller's
//! memory and are the caller's to wipe. A NULL or empty passphrase is none.
//!
//! An account index is below 2^31: a larger one is `KMS_ERR_CRYPTO`.
//!
//! Signing is slow next to an elliptic-curve signature, and slowest under
//! the two 128s schemes: call it off the UI thread.

use std::ffi::c_char;
use std::panic::catch_unwind;
use std::slice;

use krusty_kms::l1_account::{
    L1_ADDRESS_BYTES, L1_MAX_AUTHORIZATION_BYTES, L1_PUBLIC_KEY_BYTES, L1_TX_HASH_BYTES,
};
use krusty_kms::L1Scheme;

use crate::error::*;
use crate::helpers::{read_cstr, read_cstr_optional, write_bytes_output};

/// The mnemonic and the passphrase, an empty passphrase read as none.
unsafe fn secrets<'a>(
    mnemonic: *const c_char,
    passphrase: *const c_char,
) -> Result<(&'a str, Option<&'a str>), i32> {
    let mnemonic = read_cstr(mnemonic)?;
    let passphrase = read_cstr_optional(passphrase)?;
    Ok((mnemonic, Some(passphrase).filter(|p| !p.is_empty())))
}

fn scheme(tag: u8) -> Result<L1Scheme, i32> {
    L1Scheme::from_tag(tag).map_err(|_| KMS_ERR_INVALID_INPUT)
}

/// The length in bytes of an authorization under `scheme_tag`.
///
/// `KMS_ERR_INVALID_INPUT` for a tag no scheme has.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_authorization_len(scheme_tag: u8, out_len: *mut usize) -> i32 {
    catch_unwind(|| {
        if out_len.is_null() {
            return KMS_ERR_NULL_POINTER;
        }
        match scheme(scheme_tag) {
            Ok(scheme) => {
                *out_len = scheme.authorization_bytes();
                KMS_OK
            }
            Err(status) => status,
        }
    })
    .unwrap_or(KMS_ERR_INTERNAL)
}

/// The public key of `scheme_tag` for account `account_index`, derived from
/// the mnemonic. `out` takes 32 bytes.
///
/// `KMS_ERR_INVALID_INPUT` for a tag no scheme has and for a mnemonic or
/// passphrase that is not UTF-8, `KMS_ERR_CRYPTO` if the derivation fails:
/// an invalid mnemonic, or an account index of 2^31 or more.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_public_key(
    mnemonic: *const c_char,
    scheme_tag: u8,
    account_index: u32,
    passphrase: *const c_char,
    out: *mut u8,
) -> i32 {
    catch_unwind(|| {
        let (mnemonic, passphrase) = match secrets(mnemonic, passphrase) {
            Ok(secrets) => secrets,
            Err(status) => return status,
        };
        if out.is_null() {
            return KMS_ERR_NULL_POINTER;
        }
        let scheme = match scheme(scheme_tag) {
            Ok(scheme) => scheme,
            Err(status) => return status,
        };
        match krusty_kms::l1_public_key(mnemonic, passphrase, scheme, account_index) {
            Ok(key) => {
                std::ptr::copy_nonoverlapping(key.as_ptr(), out, L1_PUBLIC_KEY_BYTES);
                KMS_OK
            }
            Err(_) => KMS_ERR_CRYPTO,
        }
    })
    .unwrap_or(KMS_ERR_INTERNAL)
}

/// The address of the account `public_key` (32 bytes) controls under the
/// network's default account definition. `out` takes 32 bytes. Takes no
/// secret.
///
/// Provisional: it tracks the network's reference implementation, and
/// changes if the network's address does.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_address(
    scheme_tag: u8,
    public_key: *const u8,
    out: *mut u8,
) -> i32 {
    catch_unwind(|| {
        if public_key.is_null() || out.is_null() {
            return KMS_ERR_NULL_POINTER;
        }
        let scheme = match scheme(scheme_tag) {
            Ok(scheme) => scheme,
            Err(status) => return status,
        };
        let mut key = [0u8; L1_PUBLIC_KEY_BYTES];
        key.copy_from_slice(slice::from_raw_parts(public_key, L1_PUBLIC_KEY_BYTES));
        let address = krusty_kms::l1_address(scheme, &key);
        std::ptr::copy_nonoverlapping(address.as_ptr(), out, L1_ADDRESS_BYTES);
        KMS_OK
    })
    .unwrap_or(KMS_ERR_INTERNAL)
}

/// Signs `tx_hash` (32 bytes) with the key of `scheme_tag` for account
/// `account_index`, and writes the authorization a transaction carries.
///
/// The two-call pattern costs no signature: with `out` NULL, or `out_len`
/// below the authorization's length, the length is written to
/// `out_written` (if it is not NULL) and nothing is signed: `KMS_OK` for
/// NULL, `KMS_ERR_BUFFER_TOO_SMALL` otherwise. That answer depends on the
/// scheme alone. It does not say the mnemonic or the account index is
/// valid: they are only parsed when signing. The sizing call still needs a
/// non-NULL mnemonic and `tx_hash`.
///
/// When signing: `KMS_ERR_NULL_POINTER` for a NULL mnemonic or `tx_hash`,
/// `KMS_ERR_INVALID_INPUT` for a tag no scheme has and for a mnemonic or
/// passphrase that is not UTF-8, `KMS_ERR_CRYPTO` for an invalid mnemonic or
/// an account index of 2^31 or more. Signing is deterministic.
///
/// The signature says the key approved these 32 bytes. What they stand for
/// is the caller's to check before calling.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_authorize_tx(
    mnemonic: *const c_char,
    scheme_tag: u8,
    account_index: u32,
    passphrase: *const c_char,
    tx_hash: *const u8,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    catch_unwind(|| {
        let (mnemonic, passphrase) = match secrets(mnemonic, passphrase) {
            Ok(secrets) => secrets,
            Err(status) => return status,
        };
        if tx_hash.is_null() {
            return KMS_ERR_NULL_POINTER;
        }
        let scheme = match scheme(scheme_tag) {
            Ok(scheme) => scheme,
            Err(status) => return status,
        };
        let needed = scheme.authorization_bytes();
        if out.is_null() || out_len < needed {
            if !out_written.is_null() {
                *out_written = needed;
            }
            return if out.is_null() {
                KMS_OK
            } else {
                KMS_ERR_BUFFER_TOO_SMALL
            };
        }
        let mut hash = [0u8; L1_TX_HASH_BYTES];
        hash.copy_from_slice(slice::from_raw_parts(tx_hash, L1_TX_HASH_BYTES));
        match krusty_kms::l1_authorize_tx(mnemonic, passphrase, scheme, account_index, &hash) {
            Ok(authorization) => write_bytes_output(&authorization, out, out_len, out_written),
            Err(_) => KMS_ERR_CRYPTO,
        }
    })
    .unwrap_or(KMS_ERR_INTERNAL)
}

/// Whether `authorization` is a valid authorization of `tx_hash` (32 bytes):
/// `*out_valid` is 1 or 0.
///
/// 0 is for an invalid signature and for a malformed authorization of a
/// known scheme: empty (`authorization` may then be NULL), or of the wrong
/// length for its tag.
/// `KMS_ERR_INVALID_INPUT` is for a first byte that is the tag of no scheme
/// this build has, whatever follows it, so that a later scheme's
/// authorization is never called invalid.
///
/// 1 says the key in the authorization signed this hash. It says nothing
/// about whose key it is.
#[no_mangle]
pub unsafe extern "C" fn kms_l1_verify_tx(
    authorization: *const u8,
    authorization_len: usize,
    tx_hash: *const u8,
    out_valid: *mut u8,
) -> i32 {
    catch_unwind(|| {
        if tx_hash.is_null() || out_valid.is_null() {
            return KMS_ERR_NULL_POINTER;
        }
        if authorization_len == 0 {
            *out_valid = 0;
            return KMS_OK;
        }
        if authorization.is_null() {
            return KMS_ERR_NULL_POINTER;
        }
        // Only the tag is read from an input longer than any authorization.
        let readable = authorization_len.min(L1_MAX_AUTHORIZATION_BYTES + 1);
        let authorization = slice::from_raw_parts(authorization, readable);
        let mut hash = [0u8; L1_TX_HASH_BYTES];
        hash.copy_from_slice(slice::from_raw_parts(tx_hash, L1_TX_HASH_BYTES));
        if let Some(&tag) = authorization.first() {
            if let Err(status) = scheme(tag) {
                return status;
            }
        }
        match krusty_kms::l1_verify_tx(authorization, &hash) {
            Ok(valid) => {
                *out_valid = u8::from(valid);
                KMS_OK
            }
            Err(_) => KMS_ERR_CRYPTO,
        }
    })
    .unwrap_or(KMS_ERR_INTERNAL)
}

#[cfg(test)]
mod tests;
