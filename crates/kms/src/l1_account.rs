//! Transaction signers for Starknet L1, the network whose transactions carry
//! a hash-based signature that the network itself checks.
//!
//! A scheme is named on the wire by a one-byte tag. One is built here so far,
//! SLH-DSA (FIPS 205) in pure mode, deterministic:
//!
//! | Tag | Scheme | Signature |
//! |---|---|---|
//! | 1 | SLH-DSA-SHA2-128s (FIPS 205) | 7,856 bytes |
//!
//! This module derives keys and addresses. It does not sign yet.
//!
//! These are not the post-quantum account signers of `pq_account`. The scheme
//! numbers differ, the BLAKE2s constructions differ, and no key is shared.
//!
//! # Keys
//!
//! ```text
//! S    = BIP-39 seed of (mnemonic, passphrase)
//! K    = SLIP-0021 node m/"Starknet L1 account"/<scheme name>/u32be(i) of S
//! seed = HMAC-SHA512(K, "<scheme name> keygen")[0..48]
//!      = SK.seed || SK.prf || PK.seed            (FIPS 205 Algorithm 18)
//! ```
//!
//! The scheme name is in the path, so no secret is ever used under two hash
//! functions. No network is in the path: one mnemonic
//! gives the same keys on every Starknet L1 network. This mapping is a
//! compatibility contract: it must not change for valid inputs.
//!
//! `S` must be the 64 bytes BIP-39 produces. `pq_account` takes a seed of any
//! length; this module is stricter so that a truncated or foreign seed is an
//! error, not a different wallet.
//!
//! # Addresses
//!
//! The address is **provisional**, unlike the key derivation. It follows the
//! reference implementation's `SNPQ/ADDRESS/v0` at commit `3de81e7` of
//! `starkware-libs/starknet-l1`, for an account controlled by one key. The
//! network is not released; if its address changes, so does this function.
//!
//! # Memory
//!
//! `K`, the keygen seed and the secret key parts live in `Zeroizing` buffers,
//! and hashers keyed by secrets wipe themselves on drop. The limits are those
//! of `pq_account` (see its Memory section).

mod scheme;
mod sha2_suite;

#[cfg(test)]
mod tests;

use crate::mnemonic::mnemonic_to_seed;
use crate::slh::{N, SEED_LEN};
use crate::zeroizing_hmac::{hmac, slip21_key};
use ::blake2::{Blake2s256, Digest};
use krusty_kms_common::{KmsError, Result};
use scheme::L1Key;
pub use scheme::L1Scheme;
use sha2::Sha512;
use zeroize::Zeroizing;

/// Bytes of a public key, `PK.seed || PK.root`, in every scheme.
pub const L1_PUBLIC_KEY_BYTES: usize = 2 * N;
/// Bytes of an address.
pub const L1_ADDRESS_BYTES: usize = 32;
/// Bytes of a BIP-39 seed.
const BIP39_SEED_BYTES: usize = 64;

const SLIP21_ROOT_LABEL: &[u8] = b"Starknet L1 account";
const KEYGEN_SUFFIX: &[u8] = b" keygen";
/// Domain tag of an address, framed by its length as the network's hash does.
const ADDRESS_TAG: &[u8; 15] = b"SNPQ/ADDRESS/v0";

/// Largest account index, as for BIP-32 non-hardened indices.
const MAX_ACCOUNT_INDEX: u32 = 0x7fff_ffff;

/// The key pair of `scheme` for account `account_index`.
fn key_pair(seed: &[u8], scheme: L1Scheme, account_index: u32) -> Result<L1Key> {
    if seed.len() != BIP39_SEED_BYTES {
        return Err(KmsError::InvalidPrivateKey(
            "a BIP-39 seed is 64 bytes".to_string(),
        ));
    }
    if account_index > MAX_ACCOUNT_INDEX {
        return Err(KmsError::InvalidDerivationPath(format!(
            "Starknet L1 account index {account_index} must be below 2^31"
        )));
    }
    let name = scheme.name().as_bytes();
    let k = slip21_key(
        seed,
        &[SLIP21_ROOT_LABEL, name, &account_index.to_be_bytes()],
    )?;
    let expanded = hmac::<Sha512, 64>(k.as_ref(), &[name, KEYGEN_SUFFIX])?;
    let mut keygen_seed = Zeroizing::new([0u8; SEED_LEN]);
    keygen_seed.copy_from_slice(&expanded[..SEED_LEN]);
    scheme.keygen(&keygen_seed)
}

/// The public key `PK.seed || PK.root` of `scheme` for account
/// `account_index`, from a BIP-39 seed: exactly 64 bytes.
///
/// # Errors
///
/// [`KmsError::InvalidPrivateKey`] if `seed` is not 64 bytes.
/// [`KmsError::InvalidDerivationPath`] if `account_index` is not below `2^31`.
pub fn l1_public_key_from_seed(
    seed: &[u8],
    scheme: L1Scheme,
    account_index: u32,
) -> Result<[u8; L1_PUBLIC_KEY_BYTES]> {
    Ok(key_pair(seed, scheme, account_index)?.public_key())
}

/// The address of the account a key controls under the network's default
/// account definition: `BLAKE2s-256(u32le(15) || "SNPQ/ADDRESS/v0" || tag ||
/// public_key)`. An address commits to its scheme. Takes no secret.
///
/// Provisional: it tracks the network's reference implementation, and
/// changes if the network's address does (see the module's Addresses section).
pub fn l1_address(
    scheme: L1Scheme,
    public_key: &[u8; L1_PUBLIC_KEY_BYTES],
) -> [u8; L1_ADDRESS_BYTES] {
    Blake2s256::new()
        .chain_update((ADDRESS_TAG.len() as u32).to_le_bytes())
        .chain_update(ADDRESS_TAG)
        .chain_update([scheme.tag()])
        .chain_update(public_key)
        .finalize()
        .into()
}

/// [`l1_public_key_from_seed`] from a mnemonic and optional passphrase.
///
/// # Errors
///
/// As [`l1_public_key_from_seed`], and for an invalid mnemonic.
pub fn l1_public_key(
    mnemonic: &str,
    passphrase: Option<&str>,
    scheme: L1Scheme,
    account_index: u32,
) -> Result<[u8; L1_PUBLIC_KEY_BYTES]> {
    let seed = Zeroizing::new(mnemonic_to_seed(mnemonic, passphrase.unwrap_or(""))?);
    l1_public_key_from_seed(seed.as_ref(), scheme, account_index)
}
