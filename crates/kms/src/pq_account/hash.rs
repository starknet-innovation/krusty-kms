//! The BLAKE2s hash suite of SLH-DSA-BLAKE2s-128s.
//!
//! FIPS 205's SHA2 instantiation (§11.2.1) with BLAKE2s-256 in place of
//! SHA-256 and the full 32-byte address in place of the compressed one:
//!
//! ```text
//! F, H, T_l(PK.seed, ADRS, M) = Trunc_n(BLAKE2s(PK.seed || 0^48 || ADRS || M))
//! PRF(PK.seed, SK.seed, ADRS) = Trunc_n(BLAKE2s(PK.seed || 0^48 || ADRS || SK.seed))
//! PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-BLAKE2s(SK.prf, opt_rand || M))
//! H_msg(R, PK.seed, PK.root, M) = MGF1-BLAKE2s(R || PK.seed || BLAKE2s(R || PK.seed || PK.root || M), m)
//! ```
//!
//! `PK.seed || 0^48` is exactly one BLAKE2s block, so its compression is
//! computed once per key and cloned: `F` and `H` then cost one compression
//! each, as in the Cairo verifier.
//!
//! Every hash over a secret runs on `Blake2sVarCore` and its block buffer,
//! which wipe on drop (the `blake2` crate's `zeroize` feature); the
//! `Blake2s256` wrapper does not promise that, so it only hashes public data.
//! PRF outputs are returned in `Zeroizing` arrays.

use crate::slh::address::Address;
use crate::slh::blake2s::{blake2s_from, new_core, DIGEST_LEN};
use crate::slh::{HashSuite, MsgDigest, Node, MAX_DIGEST_LEN, N};
use blake2::digest::block_api::{Block, UpdateCore};
use blake2::{Blake2s256, Blake2sVarCore, Digest};
use krusty_kms_common::Result;
use zeroize::Zeroizing;

/// BLAKE2s block size.
const BLOCK_LEN: usize = 64;
/// HMAC pad bytes (RFC 2104).
const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// The per-key hash context: `PK.seed`, which `H_msg` hashes on its own, and
/// BLAKE2s after absorbing `PK.seed || 0^48`, which the other functions extend.
#[derive(Clone)]
pub(super) struct Blake2sSuite {
    pk_seed: Node,
    seeded: Blake2sVarCore,
}

impl Blake2sSuite {
    /// `Trunc_n(BLAKE2s(PK.seed || 0^48 || ADRS || parts...))`.
    fn tweak(&self, adrs: &Address, parts: &[&[u8]]) -> Zeroizing<Node> {
        let adrs = adrs.fips_bytes();
        let mut all = Vec::with_capacity(parts.len() + 1);
        all.push(adrs.as_slice());
        all.extend_from_slice(parts);
        truncate(blake2s_from(self.seeded.clone(), &all).as_ref())
    }
}

impl HashSuite for Blake2sSuite {
    fn new(pk_seed: &Node) -> Result<Self> {
        let mut seeded = new_core()?;
        let mut block = Block::<Blake2sVarCore>::default();
        block[..N].copy_from_slice(pk_seed);
        seeded.update_blocks(core::slice::from_ref(&block));
        Ok(Self {
            pk_seed: *pk_seed,
            seeded,
        })
    }

    fn f(&self, adrs: &Address, m: &Node) -> Node {
        *self.tweak(adrs, &[m])
    }

    fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node {
        *self.tweak(adrs, &[left, right])
    }

    fn t(&self, adrs: &Address, nodes: &[Node]) -> Node {
        *self.tweak(adrs, &[nodes.as_flattened()])
    }

    fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node> {
        self.tweak(adrs, &[sk_seed])
    }

    /// HMAC-BLAKE2s keyed by `SK.prf`.
    fn prf_msg(&self, sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Result<Node> {
        let mut pad = Zeroizing::new([0u8; BLOCK_LEN]);
        pad[..N].copy_from_slice(sk_prf);
        pad.iter_mut().for_each(|byte| *byte ^= IPAD);
        let inner = blake2s_from(new_core()?, &[pad.as_slice(), opt_rand, message]);
        pad.iter_mut().for_each(|byte| *byte ^= IPAD ^ OPAD);
        let mac = blake2s_from(new_core()?, &[pad.as_slice(), inner.as_slice()]);
        Ok(*truncate(mac.as_ref()))
    }

    /// MGF1-BLAKE2s with a 4-byte big-endian counter.
    fn h_msg(&self, r: &Node, pk_root: &Node, message: &[u8], m: usize) -> MsgDigest {
        let mut digest = [0u8; MAX_DIGEST_LEN];
        let inner = Blake2s256::new()
            .chain_update(r)
            .chain_update(self.pk_seed)
            .chain_update(pk_root)
            .chain_update(message)
            .finalize();
        for (counter, chunk) in (0u32..).zip(digest[..m].chunks_mut(DIGEST_LEN)) {
            let block = Blake2s256::new()
                .chain_update(r)
                .chain_update(self.pk_seed)
                .chain_update(inner)
                .chain_update(counter.to_be_bytes())
                .finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        digest
    }
}

/// The first `n` bytes, in a buffer that wipes: `PRF` returns a secret.
fn truncate(digest: &[u8]) -> Zeroizing<Node> {
    let mut node = Zeroizing::new([0u8; N]);
    node.copy_from_slice(&digest[..N]);
    node
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cached-block path equals a plain BLAKE2s over the whole input.
    #[test]
    fn tweak_matches_one_shot_blake2s() {
        let pk_seed = [7u8; N];
        let suite = Blake2sSuite::new(&pk_seed).unwrap();
        let mut adrs = Address::default();
        adrs.set_layer(3);
        adrs.set_tree(0x0102_0304_0506_0708);
        let m = [9u8; N];
        let pad = [0u8; BLOCK_LEN - N];
        for nodes in [1usize, 2, 35] {
            let input = vec![m; nodes];
            let expected = Blake2s256::new()
                .chain_update(pk_seed)
                .chain_update(pad)
                .chain_update(adrs.fips_bytes())
                .chain_update(input.as_flattened())
                .finalize();
            assert_eq!(
                suite.t(&adrs, &input),
                *truncate(&expected),
                "{nodes} nodes"
            );
        }
        assert_eq!(suite.f(&adrs, &m), suite.t(&adrs, &[m]));
        assert_eq!(suite.h(&adrs, &m, &m), suite.t(&adrs, &[m, m]));
    }

    /// `H_msg` against MGF1 written out: 30 bytes are its first block, and
    /// past 32 the second block follows. This scheme is 128s alone and reads
    /// 30: no caller in this module takes the longer path, which the test pins
    /// all the same.
    #[test]
    fn h_msg_is_mgf1() {
        let (pk_seed, r, pk_root) = ([7u8; N], [8u8; N], [9u8; N]);
        let seed = [
            r.as_slice(),
            &pk_seed,
            &Blake2s256::digest([r.as_slice(), &pk_seed, &pk_root, b"message"].concat()),
        ]
        .concat();
        let expected = Blake2s256::digest([&seed[..], &0u32.to_be_bytes()].concat());
        let suite = Blake2sSuite::new(&pk_seed).unwrap();
        let digest = suite.h_msg(&r, &pk_root, b"message", 30);
        assert_eq!(digest[..30], expected[..30]);
        assert_eq!(digest[30..], [0; 4]);

        let second = Blake2s256::digest([&seed[..], &1u32.to_be_bytes()].concat());
        let digest = suite.h_msg(&r, &pk_root, b"message", 34);
        assert_eq!(digest[..32], expected[..]);
        assert_eq!(digest[32..], second[..2]);
    }
}
