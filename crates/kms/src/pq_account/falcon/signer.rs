//! Falcon-512 signing (`pq-falcon`), on `fn-dsa-sign` 0.4.0 with the
//! workspace's `sign_falcon` patch. Key generation is `keygen`'s. See the
//! parent module.

use super::keygen::{keygen, public_key_felts, XofRng, KEYGEN_SEED_LEN, SIGN_KEY_SIZE};
use super::{
    crypto_error, le_felt, negacyclic_mul, pack, reduce, verify, Poly, DEGREE, NONCE_LEN, SALT_HALF,
};
use fn_dsa_comm::codec::comp_decode;
use fn_dsa_sign::{signature_size, SigningKey, SigningKey512, FN_DSA_LOGN_512};
use krusty_kms_common::Result;
use starknet_types_core::felt::Felt;
use zeroize::Zeroizing;

/// Bytes of the seed `pq_account` derives for signing.
pub(in crate::pq_account) const SIGNING_SEED_LEN: usize = 32;

/// Falcon-512 encoded signature size.
const SIGNATURE_SIZE: usize = signature_size(FN_DSA_LOGN_512);

/// A Falcon-512 key pair. The encoded signing key and the signing seed wipe
/// on drop; `SigningKey512` wipes its own expanded key.
pub(in crate::pq_account) struct FalconKey {
    sign_key: Zeroizing<[u8; SIGN_KEY_SIZE]>,
    signing_seed: Zeroizing<[u8; SIGNING_SEED_LEN]>,
    h: Poly,
}

impl FalconKey {
    /// The key `keygen_seed` generates, signing with `signing_seed`.
    pub(in crate::pq_account) fn from_seeds(
        keygen_seed: &[u8; KEYGEN_SEED_LEN],
        signing_seed: &[u8; SIGNING_SEED_LEN],
    ) -> Result<Self> {
        let (sign_key, h) = keygen(keygen_seed)?;
        Ok(Self {
            sign_key,
            signing_seed: Zeroizing::new(*signing_seed),
            h,
        })
    }

    pub(in crate::pq_account) fn public_key(&self) -> Vec<Felt> {
        public_key_felts(&self.h)
    }

    /// Signs `hash` and checks the result as the contract will before
    /// returning it, so a faulty signature never leaves.
    pub(in crate::pq_account) fn sign(&self, hash: &Felt) -> Result<Vec<Felt>> {
        let mut signer = SigningKey512::decode(self.sign_key.as_ref())
            .ok_or_else(|| crypto_error("malformed signing key"))?;
        let hash_be = hash.to_bytes_be();
        let mut rng = XofRng::new(
            b"Falcon-512 signing randomness",
            &[self.signing_seed.as_ref(), &hash_be],
        );
        let mut encoded = [0u8; SIGNATURE_SIZE];
        signer
            .sign_falcon(&mut rng, &hash.to_bytes_le(), &mut encoded)
            .ok_or_else(|| crypto_error("signing failed"))?;
        let mut s2 = [0i16; DEGREE];
        if !comp_decode(&encoded[1 + NONCE_LEN..], &mut s2) {
            return Err(crypto_error("signer returned a malformed signature"));
        }
        let s1: Poly = core::array::from_fn(|i| reduce(i64::from(s2[i])));
        let mut felts = pack(&s1);
        felts.push(le_felt(&encoded[1..=SALT_HALF]));
        felts.push(le_felt(&encoded[1 + SALT_HALF..=NONCE_LEN]));
        felts.extend(pack(&negacyclic_mul(&s1, &self.h)));
        if !verify(&self.public_key(), hash, &felts) {
            return Err(crypto_error("signature failed its own verification"));
        }
        Ok(felts)
    }
}
