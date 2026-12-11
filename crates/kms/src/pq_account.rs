//! Post-quantum signers for the Bramble post-quantum account contract.
//!
//! Two schemes, identified by the scheme id the account stores:
//!
//! - `1`, SLH-DSA-BLAKE2s-128s: FIPS 205's SLH-DSA-128s construction with every
//!   hash instantiated from BLAKE2s-256 (see `hash`). Not FIPS 205 conformant;
//!   it exists because SHAKE costs too much gas to verify on Starknet today.
//! - `2`, Falcon-512 with the standard SHAKE-256 hash-to-point (see `falcon`).
//!
//! # Keys
//!
//! Each scheme's key for account `i` is derived from the BIP-39 seed through
//! SLIP-0021, never from the Stark key:
//!
//! ```text
//! S = BIP-39 seed of (mnemonic, passphrase)
//! K = SLIP-0021 node m/"Starknet post-quantum account"/<scheme label>/u32be(i) of S
//! ```
//!
//! SLIP-0021's master key is `HMAC-SHA512("Symmetric key seed", S)`, unrelated
//! to BIP-32's `"Bitcoin seed"`, so these keys share nothing with the Stark
//! keys of the same mnemonic. The scheme label is part of the path, so moving
//! an account to another scheme never reuses key material. From `K`:
//!
//! ```text
//! SLH-DSA:  SK.seed || SK.prf || PK.seed = HMAC-SHA512(K, "SLH-DSA-BLAKE2s-128s keygen")[0..48]
//! Falcon:   keygen seed                  = HMAC-SHA512(K, "Falcon-512 keygen")[0..32]
//!           signing seed                 = HMAC-SHA512(K, "Falcon-512 signing")[0..32]
//! ```
//!
//! Falcon-512 key generation needs the `pq-falcon-keys` feature and signing
//! the `pq-falcon` feature, which includes it (see `falcon`); without them
//! they fail, and verification still works.
//!
//! # Messages and encoding
//!
//! Both schemes sign a Starknet hash (a felt) and output felts in the exact
//! layout the account contract verifies; the account wraps them in its own
//! `[version, scheme, ...]` header, which is not added here.
//!
//! - SLH-DSA signs the hash's 32 big-endian bytes through the pure interface
//!   with an empty context (`M' = 0x00 || 0x00 || M`). Every 16-byte string is
//!   one felt holding its bytes in little-endian order: the public key is
//!   `[PK.seed, PK.root]` and the signature 491 felts.
//! - Falcon-512's encoding is described in `falcon`.
//!
//! # Memory
//!
//! `K`, the keygen seeds and the secret key parts live in `Zeroizing` buffers,
//! and BLAKE2s and SHA-2 hashers keyed by secrets wipe themselves on drop.
//! Not covered: copies the compiler makes when it moves a value, register
//! spills, hash compression temporaries, and what the BIP-39 seed step leaves
//! outside the stack (see `mnemonic`'s Memory section). Public keys and
//! signatures are public and not wiped.

mod address;
mod falcon;
mod hash;
mod slh;

#[cfg(test)]
mod tests;

use crate::mnemonic::mnemonic_to_seed;
use crate::zeroizing_hmac::{hmac, slip21_key};
use krusty_kms_common::{KmsError, Result};
use sha2::Sha512;
use starknet_types_core::felt::Felt;
use zeroize::Zeroizing;

/// SLH-DSA-128s security parameter `n`: bytes per hash value.
const N: usize = 16;

/// `PK.seed`, the public per-key hash salt.
type PkSeed = [u8; N];

const SLIP21_ROOT_LABEL: &[u8] = b"Starknet post-quantum account";
const SLH_KEYGEN_TAG: &[u8] = b"SLH-DSA-BLAKE2s-128s keygen";
#[cfg(feature = "pq-falcon-keys")]
const FALCON_KEYGEN_TAG: &[u8] = b"Falcon-512 keygen";
#[cfg(feature = "pq-falcon")]
const FALCON_SIGNING_TAG: &[u8] = b"Falcon-512 signing";

/// Largest account index, as for BIP-32 non-hardened indices.
const MAX_ACCOUNT_INDEX: u32 = 0x7fff_ffff;

/// Felts in an SLH-DSA-BLAKE2s-128s public key.
pub const SLH_PUBLIC_KEY_FELTS: usize = 2;
/// Felts in an SLH-DSA-BLAKE2s-128s signature.
pub const SLH_SIGNATURE_FELTS: usize = slh::SIGNATURE_NODES;
/// Felts in a Falcon-512 public key.
pub const FALCON_PUBLIC_KEY_FELTS: usize = falcon::PUBLIC_KEY_FELTS;
/// Felts in a Falcon-512 signature.
pub const FALCON_SIGNATURE_FELTS: usize = falcon::SIGNATURE_FELTS;

/// A post-quantum signature scheme the account contract verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqScheme {
    /// SLH-DSA-BLAKE2s-128s, scheme id 1.
    SlhDsaBlake2s128s,
    /// Falcon-512 with the SHAKE-256 hash-to-point, scheme id 2.
    Falcon512,
}

impl PqScheme {
    /// The scheme for an account scheme id.
    ///
    /// # Errors
    ///
    /// [`KmsError::InvalidDerivationPath`] for an id no scheme has.
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Self::SlhDsaBlake2s128s),
            2 => Ok(Self::Falcon512),
            _ => Err(KmsError::InvalidDerivationPath(format!(
                "unknown post-quantum scheme id {id}"
            ))),
        }
    }

    /// The scheme id the account contract stores.
    pub fn id(self) -> u8 {
        match self {
            Self::SlhDsaBlake2s128s => 1,
            Self::Falcon512 => 2,
        }
    }

    fn slip21_label(self) -> &'static [u8] {
        match self {
            Self::SlhDsaBlake2s128s => b"SLH-DSA-BLAKE2s-128s",
            Self::Falcon512 => b"Falcon-512",
        }
    }
}

/// An SLH-DSA-BLAKE2s-128s key pair. The secret parts wipe on drop.
pub(crate) struct SlhKey {
    sk_seed: Zeroizing<[u8; N]>,
    sk_prf: Zeroizing<[u8; N]>,
    pk_seed: PkSeed,
    pk_root: [u8; N],
}

impl SlhKey {
    /// `slh_keygen_internal` (FIPS 205 Algorithm 18) from
    /// `SK.seed || SK.prf || PK.seed`.
    fn from_seed(seed: &[u8; 3 * N]) -> Result<Self> {
        let mut sk_seed = Zeroizing::new([0u8; N]);
        let mut sk_prf = Zeroizing::new([0u8; N]);
        let mut pk_seed = [0u8; N];
        sk_seed.copy_from_slice(&seed[..N]);
        sk_prf.copy_from_slice(&seed[N..2 * N]);
        pk_seed.copy_from_slice(&seed[2 * N..]);
        let suite = hash::HashSuite::new(&pk_seed)?;
        let pk_root = slh::public_root(&suite, &sk_seed);
        Ok(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }

    fn public_key(&self) -> Vec<Felt> {
        vec![node_to_felt(&self.pk_seed), node_to_felt(&self.pk_root)]
    }

    fn sign(&self, hash: &Felt) -> Result<Vec<Felt>> {
        let signature = slh::sign_internal(self, &pure_message(hash))?;
        Ok(signature.iter().map(node_to_felt).collect())
    }
}

/// `K` for `scheme` and account `account_index`. Wiped on drop.
fn scheme_key(seed: &[u8], scheme: PqScheme, account_index: u32) -> Result<Zeroizing<[u8; 32]>> {
    if account_index > MAX_ACCOUNT_INDEX {
        return Err(KmsError::InvalidDerivationPath(format!(
            "post-quantum account index {account_index} must be below 2^31"
        )));
    }
    slip21_key(
        seed,
        &[
            SLIP21_ROOT_LABEL,
            scheme.slip21_label(),
            &account_index.to_be_bytes(),
        ],
    )
}

fn slh_key(seed: &[u8], account_index: u32) -> Result<SlhKey> {
    let k = scheme_key(seed, PqScheme::SlhDsaBlake2s128s, account_index)?;
    let expanded = hmac::<Sha512, 64>(k.as_ref(), &[SLH_KEYGEN_TAG])?;
    let mut keygen_seed = Zeroizing::new([0u8; 3 * N]);
    keygen_seed.copy_from_slice(&expanded[..3 * N]);
    SlhKey::from_seed(&keygen_seed)
}

/// The Falcon keygen seed from the scheme key `k` for one account.
#[cfg(feature = "pq-falcon-keys")]
fn falcon_keygen_seed(k: &[u8]) -> Result<Zeroizing<[u8; falcon::KEYGEN_SEED_LEN]>> {
    let keygen = hmac::<Sha512, 64>(k, &[FALCON_KEYGEN_TAG])?;
    let mut keygen_seed = Zeroizing::new([0u8; falcon::KEYGEN_SEED_LEN]);
    keygen_seed.copy_from_slice(&keygen[..falcon::KEYGEN_SEED_LEN]);
    Ok(keygen_seed)
}

#[cfg(feature = "pq-falcon")]
fn falcon_key(seed: &[u8], account_index: u32) -> Result<falcon::FalconKey> {
    let k = scheme_key(seed, PqScheme::Falcon512, account_index)?;
    let keygen_seed = falcon_keygen_seed(k.as_ref())?;
    let signing = hmac::<Sha512, 64>(k.as_ref(), &[FALCON_SIGNING_TAG])?;
    let mut signing_seed = Zeroizing::new([0u8; falcon::SIGNING_SEED_LEN]);
    signing_seed.copy_from_slice(&signing[..falcon::SIGNING_SEED_LEN]);
    falcon::FalconKey::from_seeds(&keygen_seed, &signing_seed)
}

#[cfg(not(feature = "pq-falcon-keys"))]
fn falcon_keys_disabled() -> KmsError {
    KmsError::CryptoError(
        "Falcon-512 key generation needs the `pq-falcon-keys` feature".to_string(),
    )
}

#[cfg(not(feature = "pq-falcon"))]
fn falcon_signing_disabled() -> KmsError {
    KmsError::CryptoError("Falcon-512 signing needs the `pq-falcon` feature".to_string())
}

/// The account contract's public key felts for `scheme`, from a BIP-39 seed.
///
/// # Errors
///
/// [`KmsError::InvalidDerivationPath`] if `account_index` is not below `2^31`.
/// [`KmsError::CryptoError`] for Falcon-512 without the `pq-falcon-keys` feature.
pub fn pq_public_key_from_seed(
    seed: &[u8],
    scheme: PqScheme,
    account_index: u32,
) -> Result<Vec<Felt>> {
    match scheme {
        PqScheme::SlhDsaBlake2s128s => Ok(slh_key(seed, account_index)?.public_key()),
        #[cfg(feature = "pq-falcon-keys")]
        PqScheme::Falcon512 => {
            let k = scheme_key(seed, PqScheme::Falcon512, account_index)?;
            let keygen_seed = falcon_keygen_seed(k.as_ref())?;
            falcon::public_key(&keygen_seed)
        }
        #[cfg(not(feature = "pq-falcon-keys"))]
        PqScheme::Falcon512 => Err(falcon_keys_disabled()),
    }
}

/// Signs a Starknet hash for the account contract with `scheme`, from a
/// BIP-39 seed. Deterministic: the same key and hash give the same felts.
///
/// # Errors
///
/// [`KmsError::InvalidDerivationPath`] if `account_index` is not below `2^31`.
/// [`KmsError::CryptoError`] for Falcon-512 without the `pq-falcon` feature.
pub fn sign_pq_hash_from_seed(
    seed: &[u8],
    scheme: PqScheme,
    account_index: u32,
    hash: &Felt,
) -> Result<Vec<Felt>> {
    match scheme {
        PqScheme::SlhDsaBlake2s128s => slh_key(seed, account_index)?.sign(hash),
        #[cfg(feature = "pq-falcon")]
        PqScheme::Falcon512 => falcon_key(seed, account_index)?.sign(hash),
        #[cfg(not(feature = "pq-falcon"))]
        PqScheme::Falcon512 => Err(falcon_signing_disabled()),
    }
}

/// [`pq_public_key_from_seed`] from a mnemonic and optional passphrase.
///
/// # Errors
///
/// As [`pq_public_key_from_seed`], and for an invalid mnemonic.
pub fn pq_public_key(
    mnemonic: &str,
    passphrase: Option<&str>,
    scheme: PqScheme,
    account_index: u32,
) -> Result<Vec<Felt>> {
    let seed = Zeroizing::new(mnemonic_to_seed(mnemonic, passphrase.unwrap_or(""))?);
    pq_public_key_from_seed(seed.as_ref(), scheme, account_index)
}

/// [`sign_pq_hash_from_seed`] from a mnemonic and optional passphrase.
///
/// # Errors
///
/// As [`sign_pq_hash_from_seed`], and for an invalid mnemonic.
pub fn sign_pq_hash(
    mnemonic: &str,
    passphrase: Option<&str>,
    scheme: PqScheme,
    account_index: u32,
    hash: &Felt,
) -> Result<Vec<Felt>> {
    let seed = Zeroizing::new(mnemonic_to_seed(mnemonic, passphrase.unwrap_or(""))?);
    sign_pq_hash_from_seed(seed.as_ref(), scheme, account_index, hash)
}

/// Verifies felts from [`sign_pq_hash`] against a public key, as the account
/// contract's verifier does. Takes no secret; `Ok(false)` for any malformed
/// key or signature.
///
/// # Errors
///
/// Only for an internal hash setup failure.
pub fn verify_pq_hash(
    scheme: PqScheme,
    public_key: &[Felt],
    hash: &Felt,
    signature: &[Felt],
) -> Result<bool> {
    match scheme {
        PqScheme::SlhDsaBlake2s128s => {
            // Lengths first, so an oversized input is refused before any work.
            if public_key.len() != SLH_PUBLIC_KEY_FELTS || signature.len() != SLH_SIGNATURE_FELTS {
                return Ok(false);
            }
            let (Some(key), Some(nodes)) = (felts_to_nodes(public_key), felts_to_nodes(signature))
            else {
                return Ok(false);
            };
            slh::verify_internal(&key[0], &key[1], &pure_message(hash), &nodes)
        }
        PqScheme::Falcon512 => Ok(falcon::verify(public_key, hash, signature)),
    }
}

/// `0x00 || 0x00 || hash` as 32 big-endian bytes: FIPS 205's pure message
/// with an empty context.
fn pure_message(hash: &Felt) -> [u8; 34] {
    let mut message = [0u8; 34];
    message[2..].copy_from_slice(&hash.to_bytes_be());
    message
}

/// A 16-byte string as the felt holding its bytes in little-endian order.
fn node_to_felt(node: &[u8; N]) -> Felt {
    Felt::from(u128::from_le_bytes(*node))
}

/// The inverse of [`node_to_felt`]; `None` if any felt is 2^128 or more.
fn felts_to_nodes(felts: &[Felt]) -> Option<Vec<[u8; N]>> {
    felts
        .iter()
        .map(|felt| u128::try_from(*felt).ok().map(u128::to_le_bytes))
        .collect()
}
