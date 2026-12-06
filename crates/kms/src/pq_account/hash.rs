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

use super::address::Address;
use super::{PkSeed, N};
use blake2::digest::block_api::{Block, Buffer, UpdateCore, VariableOutputCore};
use blake2::digest::Output;
use blake2::{Blake2s256, Blake2sVarCore, Digest};
use krusty_kms_common::{KmsError, Result};
use zeroize::{Zeroize, Zeroizing};

/// BLAKE2s-256 output and block sizes.
const DIGEST_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
/// HMAC pad bytes (RFC 2104).
const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// One `n`-byte value: a tree node, a chain value or a signature element.
pub(super) type Node = [u8; N];

/// The per-key hash context: BLAKE2s after absorbing `PK.seed || 0^48`.
#[derive(Clone)]
pub(super) struct HashSuite {
    seeded: Blake2sVarCore,
}

fn new_core() -> Result<Blake2sVarCore> {
    <Blake2sVarCore as VariableOutputCore>::new(DIGEST_LEN)
        .map_err(|_| KmsError::CryptoError("BLAKE2s output size".to_string()))
}

/// `BLAKE2s(prefix-state || parts...)` on the core and its buffer, which both
/// wipe on drop. The digest is returned wiped-on-drop as well.
fn blake2s_from(mut core: Blake2sVarCore, parts: &[&[u8]]) -> Zeroizing<[u8; DIGEST_LEN]> {
    let mut buffer = Buffer::<Blake2sVarCore>::default();
    for part in parts {
        buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
    }
    let mut digest = Output::<Blake2sVarCore>::default();
    core.finalize_variable_core(&mut buffer, &mut digest);
    let mut out = Zeroizing::new([0u8; DIGEST_LEN]);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    out
}

impl HashSuite {
    pub(super) fn new(pk_seed: &PkSeed) -> Result<Self> {
        let mut seeded = new_core()?;
        let mut block = Block::<Blake2sVarCore>::default();
        block[..N].copy_from_slice(pk_seed);
        seeded.update_blocks(core::slice::from_ref(&block));
        Ok(Self { seeded })
    }

    /// `Trunc_n(BLAKE2s(PK.seed || 0^48 || ADRS || parts...))`.
    fn tweak(&self, adrs: &Address, parts: &[&[u8]]) -> Node {
        let mut all = Vec::with_capacity(parts.len() + 1);
        all.push(adrs.as_bytes().as_slice());
        all.extend_from_slice(parts);
        truncate(blake2s_from(self.seeded.clone(), &all).as_ref())
    }

    /// `F`, the WOTS+ chain and FORS leaf hash.
    pub(super) fn f(&self, adrs: &Address, m: &Node) -> Node {
        self.tweak(adrs, &[m])
    }

    /// `H`, the Merkle node hash.
    pub(super) fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node {
        self.tweak(adrs, &[left, right])
    }

    /// `T_l` over `l` concatenated nodes.
    pub(super) fn t(&self, adrs: &Address, nodes: &[Node]) -> Node {
        self.tweak(adrs, &[nodes.as_flattened()])
    }

    /// `PRF`, a WOTS+ or FORS secret value. Secret: returned wiped-on-drop.
    pub(super) fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node> {
        Zeroizing::new(self.tweak(adrs, &[sk_seed]))
    }
}

/// `PRF_msg`, the deterministic randomizer `R`: HMAC-BLAKE2s keyed by `SK.prf`.
pub(super) fn prf_msg(sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Result<Node> {
    let mut pad = Zeroizing::new([0u8; BLOCK_LEN]);
    pad[..N].copy_from_slice(sk_prf);
    pad.iter_mut().for_each(|byte| *byte ^= IPAD);
    let inner = blake2s_from(new_core()?, &[pad.as_slice(), opt_rand, message]);
    pad.iter_mut().for_each(|byte| *byte ^= IPAD ^ OPAD);
    let mac = blake2s_from(new_core()?, &[pad.as_slice(), inner.as_slice()]);
    Ok(truncate(mac.as_ref()))
}

/// `H_msg`: the `m`-byte digest that selects FORS indices and the hypertree leaf.
pub(super) fn h_msg<const M: usize>(
    r: &Node,
    pk_seed: &PkSeed,
    pk_root: &Node,
    message: &[u8],
) -> [u8; M] {
    let inner = Blake2s256::new()
        .chain_update(r)
        .chain_update(pk_seed)
        .chain_update(pk_root)
        .chain_update(message)
        .finalize();
    let mut out = [0u8; M];
    for (counter, chunk) in (0u32..).zip(out.chunks_mut(DIGEST_LEN)) {
        let block = Blake2s256::new()
            .chain_update(r)
            .chain_update(pk_seed)
            .chain_update(inner)
            .chain_update(counter.to_be_bytes())
            .finalize();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    out
}

fn truncate(digest: &[u8]) -> Node {
    let mut node = [0u8; N];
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
        let suite = HashSuite::new(&pk_seed).unwrap();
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
                .chain_update(adrs.as_bytes())
                .chain_update(input.as_flattened())
                .finalize();
            assert_eq!(suite.t(&adrs, &input), truncate(&expected), "{nodes} nodes");
        }
        assert_eq!(suite.f(&adrs, &m), suite.t(&adrs, &[m]));
        assert_eq!(suite.h(&adrs, &m, &m), suite.t(&adrs, &[m, m]));
    }
}
