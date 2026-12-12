//! Falcon-512 key generation (`pq-falcon-keys`), on `fn-dsa-kgen` 0.4.0 as
//! published: no patched crate is needed to derive a key. See the parent
//! module.

use super::{crypto_error, ntt, pack, Poly, DEGREE};
use crate::zeroizing_hmac::hmac;
use fn_dsa_comm::codec::modq_decode;
use fn_dsa_comm::mq;
use fn_dsa_kgen::{
    sign_key_size, vrfy_key_size, CryptoRng, KeyPairGenerator, KeyPairGenerator512, RngCore,
    RngError, FN_DSA_LOGN_512,
};
use krusty_kms_common::Result;
use sha2::Sha512;
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use starknet_types_core::felt::Felt;
use zeroize::Zeroizing;

/// Bytes of the key generation seed.
pub(super) const KEYGEN_SEED_LEN: usize = 32;

const FALCON_KEYGEN_TAG: &[u8] = b"Falcon-512 keygen";

/// The key generation seed of one account from its Falcon scheme key `k`
/// (`HMAC-SHA512(K, "Falcon-512 keygen")[0..32]`, see `pq_account`).
pub(in crate::pq_account) fn keygen_seed(k: &[u8]) -> Result<Zeroizing<[u8; KEYGEN_SEED_LEN]>> {
    let keygen = hmac::<Sha512, 64>(k, &[FALCON_KEYGEN_TAG])?;
    let mut seed = Zeroizing::new([0u8; KEYGEN_SEED_LEN]);
    seed.copy_from_slice(&keygen[..KEYGEN_SEED_LEN]);
    Ok(seed)
}

/// Falcon-512 encoded key sizes.
pub(super) const SIGN_KEY_SIZE: usize = sign_key_size(FN_DSA_LOGN_512);
const VRFY_KEY_SIZE: usize = vrfy_key_size(FN_DSA_LOGN_512);

/// `fn-dsa`'s Falcon-512 key generation, drawing from `keygen_seed`: the
/// encoded signing key, which wipes on drop, and the public polynomial `h`.
pub(super) fn keygen(
    keygen_seed: &[u8; KEYGEN_SEED_LEN],
) -> Result<(Zeroizing<[u8; SIGN_KEY_SIZE]>, Poly)> {
    let mut sign_key = Zeroizing::new([0u8; SIGN_KEY_SIZE]);
    let mut vrfy_key = [0u8; VRFY_KEY_SIZE];
    let mut rng = XofRng::new(b"Falcon-512 keygen randomness", &[keygen_seed]);
    KeyPairGenerator512::default().keygen(
        FN_DSA_LOGN_512,
        &mut rng,
        sign_key.as_mut(),
        &mut vrfy_key,
    );
    // fn-dsa 0.4 encodes `h` in its own NTT domain; take it back to
    // coefficients, which the contract's NTT order is computed from.
    let mut h = [0u16; DEGREE];
    if modq_decode(&vrfy_key[1..], &mut h) != Some(VRFY_KEY_SIZE - 1) {
        return Err(crypto_error(
            "key generation returned a malformed public key",
        ));
    }
    mq::mqpoly_ext_to_int(FN_DSA_LOGN_512, &mut h);
    mq::mqpoly_NTT_to_int(FN_DSA_LOGN_512, &mut h);
    mq::mqpoly_int_to_ext(FN_DSA_LOGN_512, &mut h);
    Ok((sign_key, h))
}

/// The contract's public key felts for `h`.
pub(super) fn public_key_felts(h: &Poly) -> Vec<Felt> {
    pack(&ntt(h))
}

/// The public key felts of the key `keygen_seed` generates. The signing key
/// is generated too, since `fn-dsa` makes both at once, and wiped on return.
pub(in crate::pq_account) fn public_key(keygen_seed: &[u8; KEYGEN_SEED_LEN]) -> Result<Vec<Felt>> {
    let (_sign_key, h) = keygen(keygen_seed)?;
    Ok(public_key_felts(&h))
}

/// A deterministic random source for `fn-dsa`: SHAKE-256 of a domain tag and
/// secret inputs. The sponge holds secret-derived state and wipes on drop
/// (`shake`'s `zeroize` feature).
pub(super) struct XofRng(<Shake256 as ExtendableOutput>::Reader);

impl XofRng {
    pub(super) fn new(tag: &[u8], inputs: &[&[u8]]) -> Self {
        let mut shake = Shake256::default();
        shake.update(tag);
        for input in inputs {
            shake.update(input);
        }
        Self(shake.finalize_xof())
    }
}

impl RngCore for XofRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.0.read(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.0.read(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), RngError> {
        self.0.read(dest);
        Ok(())
    }
}

impl CryptoRng for XofRng {}
