//! Falcon-512 key generation and signing (`pq-falcon`), on `fn-dsa` 0.4.0
//! with the workspace's `sign_falcon` patch. See the parent module.

use super::{
    crypto_error, le_felt, negacyclic_mul, ntt, pack, reduce, verify, Poly, DEGREE, NONCE_LEN,
    SALT_HALF,
};
use fn_dsa_comm::codec::{comp_decode, modq_decode};
use fn_dsa_comm::mq;
use fn_dsa_kgen::{CryptoRng, KeyPairGenerator, KeyPairGenerator512, RngCore, RngError};
use fn_dsa_sign::{
    sign_key_size, signature_size, vrfy_key_size, SigningKey, SigningKey512, FN_DSA_LOGN_512,
};
use krusty_kms_common::Result;
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use starknet_types_core::felt::Felt;
use zeroize::Zeroizing;

/// Bytes of the seeds `pq_account` derives for key generation and signing.
pub(in crate::pq_account) const KEYGEN_SEED_LEN: usize = 32;
pub(in crate::pq_account) const SIGNING_SEED_LEN: usize = 32;

/// Falcon-512 encoded key and signature sizes.
const SIGN_KEY_SIZE: usize = sign_key_size(FN_DSA_LOGN_512);
const VRFY_KEY_SIZE: usize = vrfy_key_size(FN_DSA_LOGN_512);
const SIGNATURE_SIZE: usize = signature_size(FN_DSA_LOGN_512);

/// A Falcon-512 key pair. The encoded signing key and the signing seed wipe
/// on drop; `SigningKey512` wipes its own expanded key.
pub(in crate::pq_account) struct FalconKey {
    sign_key: Zeroizing<[u8; SIGN_KEY_SIZE]>,
    signing_seed: Zeroizing<[u8; SIGNING_SEED_LEN]>,
    h: Poly,
}

impl FalconKey {
    /// `fn-dsa`'s Falcon-512 key generation, drawing from `keygen_seed`.
    pub(in crate::pq_account) fn from_seeds(
        keygen_seed: &[u8; KEYGEN_SEED_LEN],
        signing_seed: &[u8; SIGNING_SEED_LEN],
    ) -> Result<Self> {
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
        Ok(Self {
            sign_key,
            signing_seed: Zeroizing::new(*signing_seed),
            h,
        })
    }

    pub(in crate::pq_account) fn public_key(&self) -> Vec<Felt> {
        pack(&ntt(&self.h))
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

/// A deterministic random source for `fn-dsa`: SHAKE-256 of a domain tag and
/// secret inputs. The sponge holds secret-derived state and wipes on drop
/// (`shake`'s `zeroize` feature).
struct XofRng(<Shake256 as ExtendableOutput>::Reader);

impl XofRng {
    fn new(tag: &[u8], inputs: &[&[u8]]) -> Self {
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
