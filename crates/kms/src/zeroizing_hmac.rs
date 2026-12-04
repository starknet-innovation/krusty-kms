//! HMAC (RFC 2104) and HKDF-Expand (RFC 5869) whose key schedule and hash
//! states are wiped when they drop.
//!
//! Every HMAC in this crate whose key or message is secret goes through here
//! rather than the `hmac` crate. `hmac` 0.13, even with its `zeroize`
//! feature, leaves the padded key in an unwiped local of `new_from_slice` and
//! the inner hash in another of its finalization.
//!
//! Wiped: the padded key (a `Zeroizing` buffer), both SHA-2 states and their
//! block buffers (`D: ZeroizeOnDrop`, which `sha2` implements only with its
//! `zeroize` feature, so dropping the feature fails the build), the inner
//! hash, and the output (`Zeroizing`). Not wiped: copies the compiler makes
//! when it moves a value, register spills, and the temporaries of the SHA-2
//! compression and finalization functions.
//!
//! Keys longer than one block are refused rather than hashed: refusing keeps
//! the padded key the whole key schedule. PBKDF2, whose password can be
//! longer, hashes it into a wiped buffer first.

use krusty_kms_common::{KmsError, Result};
use sha2::digest::common::BlockSizeUser;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// SHA-512's block, the largest of the hashes used here.
const MAX_HMAC_BLOCK: usize = 128;
const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;
const SHA256_LEN: usize = 32;
const SHA512_LEN: usize = 64;

/// `HMAC-D(key, message[0] || message[1] || ...)`.
///
/// # Errors
///
/// `CryptoError` if `key` is longer than one block of `D`, or `N` is not
/// `D`'s output size. Both are fixed by the caller, never by input data.
pub(crate) fn hmac<D, const N: usize>(key: &[u8], message: &[&[u8]]) -> Result<Zeroizing<[u8; N]>>
where
    D: Digest + BlockSizeUser + ZeroizeOnDrop,
{
    let block = D::block_size();
    if key.len() > block || block > MAX_HMAC_BLOCK || N != <D as Digest>::output_size() {
        return Err(KmsError::CryptoError(
            "HMAC key must fit one block and the output its digest".to_string(),
        ));
    }
    let mut pad = Zeroizing::new([0u8; MAX_HMAC_BLOCK]);
    let pad = &mut pad[..block];
    pad[..key.len()].copy_from_slice(key);
    pad.iter_mut().for_each(|byte| *byte ^= IPAD);
    let mut inner = D::new_with_prefix(&*pad);
    for part in message {
        inner.update(part);
    }
    let mut inner_hash = inner.finalize();
    pad.iter_mut().for_each(|byte| *byte ^= IPAD ^ OPAD);
    let outer = D::new_with_prefix(&*pad).chain_update(&inner_hash);
    inner_hash.as_mut_slice().zeroize();
    Ok(take_output(&mut outer.finalize()))
}

/// HKDF-Expand with HMAC-SHA256: the first `L` bytes of
/// `T(1) || T(2) || ...`, where `T(i) = HMAC(prk, T(i-1) || info || i)`.
///
/// # Errors
///
/// `CryptoError` if `L` exceeds the `255 * 32` bytes HKDF can produce.
pub(crate) fn hkdf_sha256_expand<const L: usize>(
    prk: &[u8; SHA256_LEN],
    info: &[u8],
) -> Result<Zeroizing<[u8; L]>> {
    if L > 255 * SHA256_LEN {
        return Err(KmsError::CryptoError(
            "HKDF-SHA256 output is limited to 8160 bytes".to_string(),
        ));
    }
    let mut okm = Zeroizing::new([0u8; L]);
    let mut previous = Zeroizing::new([0u8; SHA256_LEN]);
    for (counter, chunk) in (1..=u8::MAX).zip(okm.chunks_mut(SHA256_LEN)) {
        let chained: &[u8] = if counter == 1 { &[] } else { &previous[..] };
        let block = hmac::<Sha256, SHA256_LEN>(prk, &[chained, info, &[counter]])?;
        chunk.copy_from_slice(&block[..chunk.len()]);
        previous.copy_from_slice(&block[..]);
    }
    Ok(okm)
}

/// PBKDF2-HMAC-SHA512 (RFC 8018) with a 64-byte output: one block, so
/// `U_1 = HMAC(P, salt[0] || salt[1] || ... || INT(1))`. A password longer
/// than one SHA-512 block is replaced by its hash, as HMAC specifies.
///
/// # Errors
///
/// None in practice: every key passed to [`hmac`] fits one block.
// ponytail: rebuilds both pads every round (4 compressions, not 2), as fast as
// `bip39`'s own (~0.75 ms native); reuse keyed hasher states if it matters.
pub(crate) fn pbkdf2_sha512(
    password: &[u8],
    salt: &[&[u8]],
    rounds: u32,
) -> Result<Zeroizing<[u8; SHA512_LEN]>> {
    let hashed: Zeroizing<[u8; SHA512_LEN]>;
    let key = if password.len() > <Sha512 as BlockSizeUser>::block_size() {
        hashed = take_output(&mut Sha512::digest(password));
        &hashed[..]
    } else {
        password
    };
    let index = 1u32.to_be_bytes();
    let first: Vec<&[u8]> = salt.iter().copied().chain([&index[..]]).collect();
    let mut u = hmac::<Sha512, SHA512_LEN>(key, &first)?;
    let mut out = u.clone();
    for _ in 1..rounds {
        u = hmac::<Sha512, SHA512_LEN>(key, &[&u[..]])?;
        out.iter_mut().zip(u.iter()).for_each(|(o, b)| *o ^= b);
    }
    Ok(out)
}

/// The key of the SLIP-0021 node at the single label `label`.
pub(crate) fn slip21_child_key(seed: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    slip21_key(seed, &[label])
}

/// The key of the SLIP-0021 node at the path `labels`, outermost first.
pub(crate) fn slip21_key(seed: &[u8], labels: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let mut node = hmac::<Sha512, 64>(b"Symmetric key seed", &[seed])?;
    for label in labels {
        node = hmac::<Sha512, 64>(&node[..32], &[&[0x00], label])?;
    }
    Ok(take_output(&mut node[32..]))
}

/// Copy a secret-bearing buffer into a wiped-on-drop array, then wipe it.
fn take_output<const N: usize>(output: &mut [u8]) -> Zeroizing<[u8; N]> {
    let mut taken = Zeroizing::new([0u8; N]);
    taken.copy_from_slice(&output[..N]);
    output.zeroize();
    taken
}

#[cfg(test)]
mod tests;
