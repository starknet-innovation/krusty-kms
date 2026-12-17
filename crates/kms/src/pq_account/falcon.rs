//! Falcon-512 for the account contract's standard SHAKE-256 verifier.
//!
//! Key generation and signing are Thomas Pornin's `fn-dsa` 0.4.0. Signing goes
//! through `sign_falcon`, which the workspace adds to `fn-dsa-sign` in a small
//! patch (`vendor/fn-dsa-sign/PATCH.md`): original (round-3) Falcon, with the
//! hash-to-point `SHAKE-256(nonce || message)` read as big-endian 16-bit words,
//! and the nonce and the sampler seed drawn separately. The message is the
//! Starknet hash as 32 **little-endian** bytes, which is how the contract
//! absorbs it.
//!
//! Timing: `fn-dsa` key generation uses integer and fixed-point arithmetic.
//! Signing uses integer-emulated floating point on `wasm32`, Bramble's build,
//! and SSE2 or NEON doubles on `x86_64` and `aarch64`, which `fn-dsa` treats as
//! constant-time for the operations it uses. Both are best effort: a compiler
//! or a WASM engine can still introduce secret-dependent branches.
//!
//! Felt layout, as the contract's `Falcon512ShakeVerifier` reads it:
//!
//! ```text
//! public key  pack(NTT(h))                               29 felts
//! signature   pack(s1) || salt_a || salt_b || pack(s1·h)  60 felts
//! ```
//!
//! `s1` is Falcon's transmitted `s2` reduced mod q, `salt_a` and `salt_b` hold
//! nonce bytes 0..20 and 20..40 in little-endian order, and `s1·h` is the
//! product in `Z_q[x]/(x^512 + 1)` the contract checks through two NTTs instead
//! of multiplying. `pack` puts nine base-q digits in each 128-bit half of a
//! felt, least significant first; the last felt holds eight. `NTT` evaluates at
//! [`roots::ROOTS`].
//!
//! Key generation and signing are deterministic. Key generation draws from
//! SHAKE-256 of the keygen seed; signing draws the nonce, then the sampler
//! seed, from SHAKE-256 of a signing seed and the hash. The same hash always
//! gives the same signature, and no fresh randomness is needed.

#[cfg(feature = "pq-falcon-keys")]
mod keygen;
mod roots;
#[cfg(feature = "pq-falcon")]
mod signer;
#[cfg(test)]
mod tests;

#[cfg(feature = "pq-falcon-keys")]
pub(super) use keygen::{keygen_seed, public_key};
#[cfg(feature = "pq-falcon")]
pub(super) use signer::{FalconKey, SIGNING_SEED_LEN};

#[cfg(feature = "pq-falcon-keys")]
use krusty_kms_common::KmsError;
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use starknet_types_core::felt::Felt;

/// Falcon-512 degree and modulus.
const DEGREE: usize = 512;
const Q: u32 = 12289;
/// Largest `||s0||^2 + ||s1||^2` Falcon-512 accepts (inclusive).
const SIG_BOUND: i64 = 34_034_726;
/// Hash-to-point keeps a 16-bit word `w` only when `w < 5q`.
const H2P_LIMIT: u32 = 5 * Q;
/// Nonce bytes in the signature, and in each salt felt.
const NONCE_LEN: usize = 40;
const SALT_HALF: usize = NONCE_LEN / 2;

/// Base-q digits per 128-bit half, and felts per packed polynomial.
const DIGITS_PER_HALF: usize = 9;
const PACKED_FELTS: usize = 29;

/// Felts in a public key and a signature.
pub(super) const PUBLIC_KEY_FELTS: usize = PACKED_FELTS;
pub(super) const SIGNATURE_FELTS: usize = 2 * PACKED_FELTS + 2;

type Poly = [u16; DEGREE];

/// Match the OZ hint verifier's canonical, nonzero public key check.
pub(super) fn valid_public_key(key: &[Felt]) -> bool {
    key.len() == PUBLIC_KEY_FELTS && key.iter().any(|x| *x != Felt::ZERO) && unpack(key).is_some()
}

/// Verifies as the contract's `Falcon512ShakeVerifier` does: canonical
/// packing, salts below 2^160, `NTT(s1) ∘ NTT(h) = NTT(hint)`, and
/// `||point - hint||^2 + ||s1||^2` within the bound over centered values.
pub(super) fn verify(public_key: &[Felt], hash: &Felt, signature: &[Felt]) -> bool {
    if public_key.len() != PUBLIC_KEY_FELTS || signature.len() != SIGNATURE_FELTS {
        return false;
    }
    let (Some(h_ntt), Some(s1), Some(hint)) = (
        unpack(public_key),
        unpack(&signature[..PACKED_FELTS]),
        unpack(&signature[PACKED_FELTS + 2..]),
    ) else {
        return false;
    };
    let (Some(salt_a), Some(salt_b)) = (
        salt_bytes(&signature[PACKED_FELTS]),
        salt_bytes(&signature[PACKED_FELTS + 1]),
    ) else {
        return false;
    };
    let (s1_ntt, hint_ntt) = (ntt(&s1), ntt(&hint));
    if (0..DEGREE).any(|j| u32::from(s1_ntt[j]) * u32::from(h_ntt[j]) % Q != u32::from(hint_ntt[j]))
    {
        return false;
    }
    let point = hash_to_point(&salt_a, &salt_b, hash);
    let norm: i64 = (0..DEGREE)
        .map(|i| {
            let s0 = centered(i64::from(point[i]) - i64::from(hint[i]));
            let s1 = centered(i64::from(s1[i]));
            s0 * s0 + s1 * s1
        })
        .sum();
    norm <= SIG_BOUND
}

/// The standard Falcon hash-to-point over `salt_a || salt_b || hash_le`.
fn hash_to_point(salt_a: &[u8; SALT_HALF], salt_b: &[u8; SALT_HALF], hash: &Felt) -> Poly {
    let mut shake = Shake256::default();
    shake.update(salt_a);
    shake.update(salt_b);
    shake.update(&hash.to_bytes_le());
    let mut reader = shake.finalize_xof();
    let mut point = [0u16; DEGREE];
    let mut filled = 0;
    while filled < DEGREE {
        let mut word = [0u8; 2];
        reader.read(&mut word);
        let w = u32::from(u16::from_be_bytes(word));
        if w < H2P_LIMIT {
            point[filled] = (w % Q) as u16;
            filled += 1;
        }
    }
    point
}

/// Evaluations at [`roots::ROOTS`], in the contract's NTT order.
fn ntt(poly: &Poly) -> Poly {
    core::array::from_fn(|j| {
        let root = u32::from(roots::ROOTS[j]);
        let value = poly
            .iter()
            .rev()
            .fold(0u32, |acc, &c| (acc * root + u32::from(c)) % Q);
        value as u16
    })
}

// Used by `signer` (`pq-falcon`) and the tests.
#[cfg_attr(not(feature = "pq-falcon"), allow(dead_code))]
/// `a · b` in `Z_q[x]/(x^512 + 1)`.
fn negacyclic_mul(a: &Poly, b: &Poly) -> Poly {
    let mut acc = [0i64; DEGREE];
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            let product = i64::from(ai) * i64::from(bj);
            if i + j < DEGREE {
                acc[i + j] += product;
            } else {
                acc[i + j - DEGREE] -= product;
            }
        }
    }
    core::array::from_fn(|i| reduce(acc[i]))
}

// Used by `signer` (`pq-falcon`) and the tests.
#[cfg_attr(not(feature = "pq-falcon"), allow(dead_code))]
fn reduce(value: i64) -> u16 {
    value.rem_euclid(i64::from(Q)) as u16
}

/// The representative of `value mod q` in `[-(q-1)/2, (q-1)/2]`.
fn centered(value: i64) -> i64 {
    let r = value.rem_euclid(i64::from(Q));
    if r > i64::from(Q - 1) / 2 {
        r - i64::from(Q)
    } else {
        r
    }
}

// Used by `keygen` (`pq-falcon-keys`), `signer` and the tests.
#[cfg_attr(not(feature = "pq-falcon-keys"), allow(dead_code))]
fn pack(poly: &Poly) -> Vec<Felt> {
    let half = |digits: &[u16]| {
        digits
            .iter()
            .rev()
            .fold(0u128, |acc, &d| acc * u128::from(Q) + u128::from(d))
    };
    poly.chunks(2 * DIGITS_PER_HALF)
        .map(|chunk| {
            let (lo, hi) = chunk.split_at(chunk.len().min(DIGITS_PER_HALF));
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(&half(hi).to_be_bytes());
            bytes[16..].copy_from_slice(&half(lo).to_be_bytes());
            Felt::from_bytes_be(&bytes)
        })
        .collect()
}

/// The inverse of [`pack`]; `None` unless every half decodes to exactly its
/// digits with nothing left over, as the contract requires.
fn unpack(felts: &[Felt]) -> Option<Poly> {
    if felts.len() != PACKED_FELTS {
        return None;
    }
    let mut poly = [0u16; DEGREE];
    let mut at = 0;
    for felt in felts {
        let bytes = felt.to_bytes_be();
        let hi = u128::from_be_bytes(bytes[..16].try_into().ok()?);
        let lo = u128::from_be_bytes(bytes[16..].try_into().ok()?);
        for mut half in [lo, hi] {
            let digits = DIGITS_PER_HALF.min(DEGREE - at);
            for _ in 0..digits {
                poly[at] = (half % u128::from(Q)) as u16;
                half /= u128::from(Q);
                at += 1;
            }
            if half != 0 {
                return None;
            }
        }
    }
    Some(poly)
}

/// A salt felt's 20 little-endian bytes; `None` at or above 2^160.
fn salt_bytes(felt: &Felt) -> Option<[u8; SALT_HALF]> {
    let bytes = felt.to_bytes_le();
    if bytes[SALT_HALF..].iter().any(|&b| b != 0) {
        return None;
    }
    bytes[..SALT_HALF].try_into().ok()
}

#[cfg(feature = "pq-falcon")]
fn le_felt(bytes: &[u8]) -> Felt {
    let mut le = [0u8; 32];
    le[..bytes.len()].copy_from_slice(bytes);
    Felt::from_bytes_le(&le)
}

#[cfg(feature = "pq-falcon-keys")]
fn crypto_error(message: impl Into<String>) -> KmsError {
    KmsError::CryptoError(format!("Falcon-512: {}", message.into()))
}
