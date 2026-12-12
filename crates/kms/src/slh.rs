//! SLH-DSA-128s (FIPS 205) over the BLAKE2s hash suite of `pq_account`.
//!
//! Follows FIPS 205 Algorithms 1–20 with parameters n = 16, h = 63, d = 7,
//! h' = 9, a = 12, k = 14, lg w = 4, m = 30. Each XMSS and FORS tree a
//! signature needs is built once, leaves first, and its authentication path
//! read off the levels; that computes every node exactly once, the same nodes
//! the recursive `xmss_node` / `fors_node` of the standard compute.
//!
//! Signing is deterministic: `opt_rand = PK.seed` (FIPS 205 §9.2).

pub(crate) mod address;
mod fors;
mod tree;
mod wots;

use crate::pq_account::hash::{h_msg, prf_msg, HashSuite};
use fors::{fors_address, fors_pk_from_sig, fors_sign};
use krusty_kms_common::Result;
use tree::{ht_sign, ht_verify};
use wots::{base_2b, LEN};
use zeroize::Zeroizing;

/// SLH-DSA-128s security parameter `n`: bytes per hash value.
pub(crate) const N: usize = 16;

/// One `n`-byte value: a tree node, a chain value or a signature element.
pub(crate) type Node = [u8; N];

/// Hypertree layers and per-layer XMSS height.
const D: u32 = 7;
const HP: u32 = 9;
/// FORS trees and their height.
const K: usize = 14;
const A: u32 = 12;
/// `H_msg` output: FORS digest, tree index and leaf index bytes.
const M: usize = 30;
const MD_LEN: usize = 21;
const TREE_IDX_LEN: usize = 7;
const TREE_BITS: u32 = 54;

const FORS_SIG_NODES: usize = K * (1 + A as usize);
const XMSS_SIG_NODES: usize = LEN + HP as usize;
/// `R || SIG_FORS || SIG_HT` in nodes: 1 + 182 + 308 = 491.
pub(crate) const SIGNATURE_NODES: usize = 1 + FORS_SIG_NODES + D as usize * XMSS_SIG_NODES;

/// An SLH-DSA-BLAKE2s-128s key pair. The secret parts wipe on drop.
pub(crate) struct SecretKey {
    sk_seed: Zeroizing<[u8; N]>,
    sk_prf: Zeroizing<[u8; N]>,
    pk_seed: Node,
    pk_root: [u8; N],
}

impl SecretKey {
    /// `slh_keygen_internal` (FIPS 205 Algorithm 18) from
    /// `SK.seed || SK.prf || PK.seed`.
    pub(crate) fn from_seed(seed: &[u8; 3 * N]) -> Result<Self> {
        let mut sk_seed = Zeroizing::new([0u8; N]);
        let mut sk_prf = Zeroizing::new([0u8; N]);
        let mut pk_seed = [0u8; N];
        sk_seed.copy_from_slice(&seed[..N]);
        sk_prf.copy_from_slice(&seed[N..2 * N]);
        pk_seed.copy_from_slice(&seed[2 * N..]);
        let suite = HashSuite::new(&pk_seed)?;
        let pk_root = tree::public_root(&suite, &sk_seed);
        Ok(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }

    /// `PK.seed`, the public half's hash salt.
    pub(crate) fn pk_seed(&self) -> &Node {
        &self.pk_seed
    }

    /// `PK.root`, the root of the top tree.
    pub(crate) fn pk_root(&self) -> &Node {
        &self.pk_root
    }
}

/// The FORS indices, hypertree tree and leaf an `H_msg` digest selects
/// (Algorithm 19 lines 6–10).
fn split_digest(digest: &[u8; M]) -> (Vec<u32>, u64, u32) {
    let indices = base_2b(&digest[..MD_LEN], A, K);
    let tree_bytes = &digest[MD_LEN..MD_LEN + TREE_IDX_LEN];
    let tree = tree_bytes
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
        & ((1 << TREE_BITS) - 1);
    let leaf_bytes = &digest[MD_LEN + TREE_IDX_LEN..];
    let leaf = (u32::from(leaf_bytes[0]) << 8 | u32::from(leaf_bytes[1])) & ((1 << HP) - 1);
    (indices, tree, leaf)
}

/// `slh_sign_internal` (Algorithm 19) with `opt_rand = PK.seed`.
pub(crate) fn sign_internal(key: &SecretKey, message: &[u8]) -> Result<Vec<Node>> {
    let suite = HashSuite::new(&key.pk_seed)?;
    let r = prf_msg(&key.sk_prf, &key.pk_seed, message)?;
    let (indices, tree, leaf) = split_digest(&h_msg(&r, &key.pk_seed, &key.pk_root, message));
    let adrs = fors_address(tree, leaf);
    let fors_sig = fors_sign(&suite, &indices, &key.sk_seed, &adrs);
    let fors_pk = fors_pk_from_sig(&suite, &fors_sig, &indices, &adrs);
    let mut sig = Vec::with_capacity(SIGNATURE_NODES);
    sig.push(r);
    sig.extend(fors_sig);
    sig.extend(ht_sign(&suite, &fors_pk, &key.sk_seed, tree, leaf));
    Ok(sig)
}

/// `slh_verify_internal` (Algorithm 20).
pub(crate) fn verify_internal(
    pk_seed: &Node,
    pk_root: &Node,
    message: &[u8],
    sig: &[Node],
) -> Result<bool> {
    if sig.len() != SIGNATURE_NODES {
        return Ok(false);
    }
    let suite = HashSuite::new(pk_seed)?;
    let (r, rest) = sig.split_at(1);
    let (fors_sig, ht_sig) = rest.split_at(FORS_SIG_NODES);
    let (indices, tree, leaf) = split_digest(&h_msg(&r[0], pk_seed, pk_root, message));
    let fors_pk = fors_pk_from_sig(&suite, fors_sig, &indices, &fors_address(tree, leaf));
    Ok(ht_verify(&suite, &fors_pk, ht_sig, tree, leaf, pk_root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_layout_matches_fips_205_128s() {
        assert_eq!(SIGNATURE_NODES * N, 7856);
        assert_eq!(D * HP, 63);
        assert_eq!(MD_LEN, (K * A as usize).div_ceil(8));
    }
}
