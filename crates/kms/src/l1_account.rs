//! Transaction signers for Starknet L1, the network whose transactions carry
//! a hash-based signature that the network itself checks.
//!
//! A scheme is named on the wire by a one-byte tag. All are SLH-DSA's
//! construction (FIPS 205), pure mode, deterministic, with the 128s
//! parameters (small signatures, slow signing) or the 128f ones (larger
//! signatures, fast signing):
//!
//! | Tag | Scheme | Signature |
//! |---|---|---|
//! | 1 | SLH-DSA-SHA2-128s (FIPS 205) | 7,856 bytes |
//! | 2 | SLH-BLAKE2s-128s (the network's BLAKE2s instantiation) | 7,856 bytes |
//! | 3 | SLH-BLAKE2s-128f (the same instantiation) | 17,088 bytes |
//! | 4 | SLH-DSA-SHA2-128f (FIPS 205) | 17,088 bytes |
//!
//! These are not the post-quantum account signers of `pq_account`. The scheme
//! numbers differ, the BLAKE2s constructions differ, and no key is shared.
//!
//! # Keys
//!
//! ```text
//! S    = BIP-39 seed of (mnemonic, passphrase)
//! K    = SLIP-0021 node m/<label> of S
//!        label = "Starknet L1 account:" || <scheme name> || ":" || decimal(i)
//! seed = HMAC-SHA512(K, "<scheme name> keygen")[0..48]
//!      = SK.seed || SK.prf || PK.seed            (FIPS 205 Algorithm 18)
//! ```
//!
//! The path is one label, so the node is a child of the master node: a
//! signer that gives an application the key of such a child and nothing else
//! of the tree, as a hardware wallet may, derives the same accounts. The
//! index is in decimal ASCII with no leading zero, so index 0 is `"0"` and
//! every byte of a label is printable: a signer that takes a label as text,
//! or that a zero byte would end, reads it whole. The label reads one way: no
//! scheme name holds a `:`, and an index has one way to be written. Its parts
//! are joined by colons, not the slashes SLIP-0021 writes between the labels
//! of a path. It does not hold the `0x00` SLIP-0021 puts before a label.
//!
//! The scheme name is in the label, so no secret is ever used under two hash
//! functions or two parameter sets. No network is in the label: one mnemonic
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
//! reference with the 128f schemes (commit `1a63e2c`) gives the same
//! addresses for the 128s ones. The
//! network is not released; if its address changes, so does this function.
//!
//! # Signing
//!
//! The message is a 32-byte transaction hash. The context string is fixed to
//! `SNPQ/TX-AUTHORIZATION/v0`, so the signed bytes are
//! `0x00 || 0x18 || context || hash` (FIPS 205 Algorithm 22) and a signature
//! made here can only be a transaction authorization. `opt_rand = PK.seed`.
//! The result is the authorization a transaction carries:
//!
//! ```text
//! tag (1 byte) || public key (32 bytes: PK.seed || PK.root) || signature
//! ```
//!
//! Nothing here binds a signature to one network: the keys are the same on
//! every Starknet L1 network and the context is fixed. An authorization is
//! valid wherever the same transaction hash is, so whether it can be replayed
//! on another network depends only on what the hash commits to. The hash of
//! [`l1_transaction`](crate::l1_transaction) commits to the network.
//!
//! # Memory
//!
//! `K`, the keygen seed and the secret key parts live in `Zeroizing` buffers,
//! and hashers keyed by secrets wipe themselves on drop. The limits are those
//! of `pq_account` (see its Memory section).

mod blake2s_suite;
mod scheme;
mod sha2_suite;

#[cfg(test)]
mod acvp_tests;
#[cfg(test)]
mod derivation_tests;
#[cfg(test)]
mod tests;

use crate::mnemonic::mnemonic_to_seed;
use crate::slh::{N, SEED_LEN};
use crate::zeroizing_hmac::{hmac, slip21_child_key};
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
/// Bytes of a transaction hash.
pub const L1_TX_HASH_BYTES: usize = 32;
/// Bytes of the longest authorization of any scheme: a 128f one.
pub const L1_MAX_AUTHORIZATION_BYTES: usize = {
    let mut longest = 0;
    let mut i = 0;
    while i < L1Scheme::ALL.len() {
        let bytes = L1Scheme::ALL[i].authorization_bytes();
        if bytes > longest {
            longest = bytes;
        }
        i += 1;
    }
    longest
};
/// Bytes of a BIP-39 seed.
const BIP39_SEED_BYTES: usize = 64;

/// What every account's SLIP-0021 label starts with.
const SLIP21_LABEL_PREFIX: &[u8] = b"Starknet L1 account:";
/// Between the scheme name and the account index in a label. No scheme name
/// holds it. Not a slash, which SLIP-0021 writes between the labels of a
/// path: the label is one, not a path of three.
const SLIP21_LABEL_SEPARATOR: u8 = b':';
const KEYGEN_SUFFIX: &[u8] = b" keygen";
/// Context string of a transaction authorization.
const TX_AUTHORIZATION_CONTEXT: &[u8; 24] = b"SNPQ/TX-AUTHORIZATION/v0";
/// Bytes of the message signed: two of header, the context, the hash.
const PURE_MESSAGE_BYTES: usize = 2 + TX_AUTHORIZATION_CONTEXT.len() + L1_TX_HASH_BYTES;
/// Domain tag of an address, framed by its length as the network's hash does.
const ADDRESS_TAG: &[u8; 15] = b"SNPQ/ADDRESS/v0";

/// Largest account index, as for BIP-32 non-hardened indices.
const MAX_ACCOUNT_INDEX: u32 = 0x7fff_ffff;

/// The SLIP-0021 label of account `account_index` under `scheme`: the prefix,
/// the scheme name, the separator, then the index in decimal ASCII with no
/// leading zero.
fn account_label(scheme: L1Scheme, account_index: u32) -> Vec<u8> {
    [
        SLIP21_LABEL_PREFIX,
        scheme.name().as_bytes(),
        &[SLIP21_LABEL_SEPARATOR],
        account_index.to_string().as_bytes(),
    ]
    .concat()
}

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
    let k = slip21_child_key(seed, &account_label(scheme, account_index))?;
    let expanded = hmac::<Sha512, 64>(k.as_ref(), &[name, KEYGEN_SUFFIX])?;
    let mut keygen_seed = Zeroizing::new([0u8; SEED_LEN]);
    keygen_seed.copy_from_slice(&expanded[..SEED_LEN]);
    scheme.keygen(&keygen_seed)
}

/// `0x00 || len(context) || context || hash`: FIPS 205's pure message.
fn pure_message(tx_hash: &[u8; L1_TX_HASH_BYTES]) -> [u8; PURE_MESSAGE_BYTES] {
    let (context, hash_at) = (
        TX_AUTHORIZATION_CONTEXT,
        PURE_MESSAGE_BYTES - L1_TX_HASH_BYTES,
    );
    let mut message = [0u8; PURE_MESSAGE_BYTES];
    message[1] = context.len() as u8;
    message[2..hash_at].copy_from_slice(context);
    message[hash_at..].copy_from_slice(tx_hash);
    message
}

/// The authorization of `tx_hash` under `key`, verified before it is returned.
fn authorize(key: &L1Key, tx_hash: &[u8; L1_TX_HASH_BYTES]) -> Result<Vec<u8>> {
    let scheme = key.scheme();
    let message = pure_message(tx_hash);
    let public_key = key.public_key();
    // A faulty signature is what a fault attack collects. It is wiped on
    // every way out of here, and returned only once it has verified. The
    // check does not stop every fault: one in computing the FORS signature,
    // or a tree below the top layer, off the signing leaf's own path, leaves
    // a signature that verifies, as what the layer above signs is computed
    // from the faulty value.
    let signature = Zeroizing::new(key.sign(&message)?.into_flattened());
    let (nodes, _) = signature.as_chunks::<N>();
    if !scheme.verify(&public_key, &message, nodes)? {
        return Err(KmsError::CryptoError(
            "Starknet L1 signature failed its own verification".to_string(),
        ));
    }
    let mut authorization = Vec::with_capacity(scheme.authorization_bytes());
    authorization.push(scheme.tag());
    authorization.extend_from_slice(&public_key);
    authorization.extend_from_slice(&signature);
    Ok(authorization)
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

/// Authorizes the transaction with hash `tx_hash`, from a BIP-39 seed:
/// `tag || public_key || signature`, [`L1Scheme::authorization_bytes`] long.
/// Deterministic: the same key and hash give the same bytes. The result is
/// verified before it is returned.
///
/// The signature commits to `tx_hash` and to nothing else. It is valid
/// wherever that hash is, so on every Starknet L1 network unless the hash
/// itself commits to one.
///
/// # Errors
///
/// As [`l1_public_key_from_seed`], and [`KmsError::CryptoError`] if the
/// signature just made does not verify.
pub fn l1_authorize_tx_from_seed(
    seed: &[u8],
    scheme: L1Scheme,
    account_index: u32,
    tx_hash: &[u8; L1_TX_HASH_BYTES],
) -> Result<Vec<u8>> {
    authorize(&key_pair(seed, scheme, account_index)?, tx_hash)
}

/// [`l1_authorize_tx_from_seed`] from a mnemonic and optional passphrase.
///
/// # Errors
///
/// As [`l1_authorize_tx_from_seed`], and for an invalid mnemonic.
pub fn l1_authorize_tx(
    mnemonic: &str,
    passphrase: Option<&str>,
    scheme: L1Scheme,
    account_index: u32,
    tx_hash: &[u8; L1_TX_HASH_BYTES],
) -> Result<Vec<u8>> {
    let seed = Zeroizing::new(mnemonic_to_seed(mnemonic, passphrase.unwrap_or(""))?);
    l1_authorize_tx_from_seed(seed.as_ref(), scheme, account_index, tx_hash)
}

/// Whether `authorization` is a well-formed authorization whose signature
/// verifies on `tx_hash` for the key it carries. Takes no secret, and takes
/// untrusted bytes: no input makes it panic, and the length is checked before
/// any hashing.
///
/// Only `Ok(true)` is acceptance, so read the value: `l1_verify_tx(..)?;`
/// alone accepts a forgery. `Ok(true)` says the key in the authorization
/// signed this hash. It says nothing about whose key that is: compare
/// [`l1_address`] of the key with the sender. `Ok(false)` says the bytes are not a valid
/// authorization of this hash: empty, of the wrong length for their tag, or
/// carrying a signature that does not verify.
///
/// # Errors
///
/// When this build cannot judge the authorization, which is not the same as
/// it being invalid: [`KmsError::InvalidDerivationPath`] for a tag no scheme
/// here has, or the hash suite's own error if it cannot be set up.
pub fn l1_verify_tx(authorization: &[u8], tx_hash: &[u8; L1_TX_HASH_BYTES]) -> Result<bool> {
    let Some((&tag, rest)) = authorization.split_first() else {
        return Ok(false);
    };
    let scheme = L1Scheme::from_tag(tag)?;
    // Lengths first, so an oversized input is refused before any work.
    if authorization.len() != scheme.authorization_bytes() {
        return Ok(false);
    }
    let (public_key, signature) = rest.split_at(L1_PUBLIC_KEY_BYTES);
    let public_key = public_key.try_into().expect("length checked above");
    let (signature, _) = signature.as_chunks::<N>();
    scheme.verify(public_key, &pure_message(tx_hash), signature)
}
