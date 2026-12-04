//! SLH-DSA-128s (FIPS 205) over the BLAKE2s hash suite in [`super::hash`].
//!
//! Follows FIPS 205 Algorithms 1–20 with parameters n = 16, h = 63, d = 7,
//! h' = 9, a = 12, k = 14, lg w = 4, m = 30. Each XMSS and FORS tree a
//! signature needs is built once, leaves first, and its authentication path
//! read off the levels; that computes every node exactly once, the same nodes
//! the recursive `xmss_node` / `fors_node` of the standard compute.
//!
//! Signing is deterministic: `opt_rand = PK.seed` (FIPS 205 §9.2).

use super::address::{Address, AddressType};
use super::hash::{h_msg, prf_msg, HashSuite, Node};
use super::SlhKey;
use krusty_kms_common::Result;
use zeroize::Zeroizing;

/// Hypertree layers and per-layer XMSS height.
const D: u32 = 7;
const HP: u32 = 9;
/// FORS trees and their height.
const K: usize = 14;
const A: u32 = 12;
/// Winternitz base (lg w = 4) and the chain counts it implies.
const LGW: u32 = 4;
const W: u32 = 1 << LGW;
const LEN1: usize = 32;
const LEN2: usize = 3;
const LEN: usize = LEN1 + LEN2;
/// `H_msg` output: FORS digest, tree index and leaf index bytes.
const M: usize = 30;
const MD_LEN: usize = 21;
const TREE_IDX_LEN: usize = 7;
const TREE_BITS: u32 = 54;

const FORS_SIG_NODES: usize = K * (1 + A as usize);
const XMSS_SIG_NODES: usize = LEN + HP as usize;
/// `R || SIG_FORS || SIG_HT` in nodes: 1 + 182 + 308 = 491.
pub(super) const SIGNATURE_NODES: usize = 1 + FORS_SIG_NODES + D as usize * XMSS_SIG_NODES;

/// `base_2b` (Algorithm 4): `out_len` big-endian `b`-bit digits of `x`.
fn base_2b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let mut bytes = x.iter();
    let (mut total, mut bits) = (0u32, 0u32);
    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        while bits < b {
            total = (total << 8) | u32::from(*bytes.next().unwrap_or(&0));
            bits += 8;
        }
        bits -= b;
        out.push((total >> bits) & ((1 << b) - 1));
        total &= (1 << bits) - 1;
    }
    out
}

/// The WOTS+ message digits followed by the checksum digits.
fn wots_digits(message: &Node) -> Vec<u32> {
    let mut digits = base_2b(message, LGW, LEN1);
    let checksum: u32 = digits.iter().map(|d| W - 1 - d).sum();
    // Left-align the 12-bit checksum in two bytes (Algorithm 7, line 7).
    let shifted = checksum << ((8 - (LEN2 as u32 * LGW) % 8) % 8);
    digits.extend(base_2b(&(shifted as u16).to_be_bytes(), LGW, LEN2));
    digits
}

/// `chain` (Algorithm 5): `steps` applications of `F` from position `start`.
fn chain(suite: &HashSuite, x: &Node, start: u32, steps: u32, adrs: &mut Address) -> Node {
    let mut tmp = *x;
    for j in start..start + steps {
        adrs.set_hash(j);
        tmp = suite.f(adrs, &tmp);
    }
    tmp
}

/// The secret value of WOTS+ chain `i` under the key pair `adrs` names.
fn wots_secret(suite: &HashSuite, sk_seed: &Node, adrs: &Address, i: usize) -> Zeroizing<Node> {
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::WotsPrf);
    sk_adrs.set_chain(i as u32);
    suite.prf(&sk_adrs, sk_seed)
}

/// Compresses the chain ends into a WOTS+ public key.
fn wots_compress(suite: &HashSuite, ends: &[Node], adrs: &Address) -> Node {
    suite.t(&adrs.with_type_keeping_key_pair(AddressType::WotsPk), ends)
}

/// `wots_pkGen` (Algorithm 6).
fn wots_pk_gen(suite: &HashSuite, sk_seed: &Node, adrs: &Address) -> Node {
    let mut chain_adrs = *adrs;
    let ends: Vec<Node> = (0..LEN)
        .map(|i| {
            let sk = wots_secret(suite, sk_seed, adrs, i);
            chain_adrs.set_chain(i as u32);
            chain(suite, &sk, 0, W - 1, &mut chain_adrs)
        })
        .collect();
    wots_compress(suite, &ends, adrs)
}

/// `wots_sign` (Algorithm 7).
fn wots_sign(suite: &HashSuite, message: &Node, sk_seed: &Node, adrs: &Address) -> Vec<Node> {
    let mut chain_adrs = *adrs;
    wots_digits(message)
        .into_iter()
        .enumerate()
        .map(|(i, digit)| {
            let sk = wots_secret(suite, sk_seed, adrs, i);
            chain_adrs.set_chain(i as u32);
            chain(suite, &sk, 0, digit, &mut chain_adrs)
        })
        .collect()
}

/// `wots_pkFromSig` (Algorithm 8).
fn wots_pk_from_sig(suite: &HashSuite, sig: &[Node], message: &Node, adrs: &Address) -> Node {
    let mut chain_adrs = *adrs;
    let ends: Vec<Node> = wots_digits(message)
        .into_iter()
        .zip(sig)
        .enumerate()
        .map(|(i, (digit, value))| {
            chain_adrs.set_chain(i as u32);
            chain(suite, value, digit, W - 1 - digit, &mut chain_adrs)
        })
        .collect();
    wots_compress(suite, &ends, adrs)
}

/// Every level of a Merkle tree, leaves first. `adrs` carries the tree's
/// type and position; `first_leaf` is the global index of its first leaf (a
/// FORS tree's offset, 0 for XMSS), so level `z` node `u` has index
/// `(first_leaf >> z) + u`.
fn merkle_levels(
    suite: &HashSuite,
    leaves: Vec<Node>,
    adrs: &Address,
    first_leaf: u32,
) -> Vec<Vec<Node>> {
    let mut node_adrs = *adrs;
    let mut levels = vec![leaves];
    for z in 1.. {
        let below = &levels[levels.len() - 1];
        if below.len() == 1 {
            break;
        }
        node_adrs.set_tree_height(z);
        let level = below
            .as_chunks::<2>()
            .0
            .iter()
            .zip(0u32..)
            .map(|(pair, u)| {
                node_adrs.set_tree_index((first_leaf >> z) + u);
                suite.h(&node_adrs, &pair[0], &pair[1])
            })
            .collect();
        levels.push(level);
    }
    levels
}

/// The authentication path of `leaf` (a local index) through `levels`.
fn auth_path(levels: &[Vec<Node>], leaf: usize) -> Vec<Node> {
    levels[..levels.len() - 1]
        .iter()
        .enumerate()
        .map(|(j, level)| level[(leaf >> j) ^ 1])
        .collect()
}

/// Climbs from a leaf to its root along `auth` (Algorithm 11 lines 6–17 and
/// Algorithm 17 lines 6–17). `leaf` is the global leaf index.
fn climb(suite: &HashSuite, mut node: Node, leaf: u32, auth: &[Node], adrs: &mut Address) -> Node {
    for (j, sibling) in (0u32..).zip(auth) {
        adrs.set_tree_height(j + 1);
        adrs.set_tree_index(leaf >> (j + 1));
        node = if (leaf >> j) & 1 == 0 {
            suite.h(adrs, &node, sibling)
        } else {
            suite.h(adrs, sibling, &node)
        };
    }
    node
}

/// The XMSS tree at `adrs`'s layer and tree address, leaves first.
fn xmss_levels(suite: &HashSuite, sk_seed: &Node, adrs: &Address) -> Vec<Vec<Node>> {
    let mut leaf_adrs = *adrs;
    leaf_adrs.set_type_and_clear(AddressType::WotsHash);
    let leaves = (0..1u32 << HP)
        .map(|u| {
            leaf_adrs.set_key_pair(u);
            wots_pk_gen(suite, sk_seed, &leaf_adrs)
        })
        .collect();
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(AddressType::Tree);
    merkle_levels(suite, leaves, &tree_adrs, 0)
}

/// The root of the top XMSS tree: `PK.root` (Algorithm 18).
pub(super) fn public_root(suite: &HashSuite, sk_seed: &Node) -> Node {
    let mut adrs = Address::default();
    adrs.set_layer(D - 1);
    let levels = xmss_levels(suite, sk_seed, &adrs);
    levels[HP as usize][0]
}

/// `xmss_pkFromSig` (Algorithm 11).
fn xmss_pk_from_sig(
    suite: &HashSuite,
    leaf: u32,
    sig: &[Node],
    message: &Node,
    adrs: &Address,
) -> Node {
    let (wots_sig, auth) = sig.split_at(LEN);
    let mut wots_adrs = *adrs;
    wots_adrs.set_type_and_clear(AddressType::WotsHash);
    wots_adrs.set_key_pair(leaf);
    let node = wots_pk_from_sig(suite, wots_sig, message, &wots_adrs);
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(AddressType::Tree);
    climb(suite, node, leaf, auth, &mut tree_adrs)
}

/// Splits a hypertree position into each layer's (tree, leaf), bottom first.
fn hypertree_path(mut tree: u64, mut leaf: u32) -> Vec<(u64, u32)> {
    (0..D)
        .map(|_| {
            let here = (tree, leaf);
            leaf = (tree & ((1 << HP) - 1)) as u32;
            tree >>= HP;
            here
        })
        .collect()
}

/// `ht_sign` (Algorithm 12), using each tree's computed root as the message
/// of the layer above.
fn ht_sign(suite: &HashSuite, message: &Node, sk_seed: &Node, tree: u64, leaf: u32) -> Vec<Node> {
    let mut sig = Vec::with_capacity(D as usize * XMSS_SIG_NODES);
    let mut signed = *message;
    for (layer, (tree, leaf)) in (0u32..).zip(hypertree_path(tree, leaf)) {
        let mut adrs = Address::default();
        adrs.set_layer(layer);
        adrs.set_tree(tree);
        let levels = xmss_levels(suite, sk_seed, &adrs);
        let mut wots_adrs = adrs;
        wots_adrs.set_type_and_clear(AddressType::WotsHash);
        wots_adrs.set_key_pair(leaf);
        sig.extend(wots_sign(suite, &signed, sk_seed, &wots_adrs));
        sig.extend(auth_path(&levels, leaf as usize));
        signed = levels[HP as usize][0];
    }
    sig
}

/// `ht_verify` (Algorithm 13).
fn ht_verify(
    suite: &HashSuite,
    message: &Node,
    sig: &[Node],
    tree: u64,
    leaf: u32,
    root: &Node,
) -> bool {
    let mut node = *message;
    for ((layer, (tree, leaf)), xmss_sig) in (0u32..)
        .zip(hypertree_path(tree, leaf))
        .zip(sig.as_chunks::<XMSS_SIG_NODES>().0)
    {
        let mut adrs = Address::default();
        adrs.set_layer(layer);
        adrs.set_tree(tree);
        node = xmss_pk_from_sig(suite, leaf, xmss_sig, &node, &adrs);
    }
    node == *root
}

/// The global index of leaf `leaf` of FORS tree `tree`.
fn fors_leaf_index(tree: usize, leaf: u32) -> u32 {
    ((tree as u32) << A) + leaf
}

/// `fors_sign` (Algorithm 16): per tree, the revealed secret and its path.
fn fors_sign(suite: &HashSuite, indices: &[u32], sk_seed: &Node, adrs: &Address) -> Vec<Node> {
    let mut sig = Vec::with_capacity(FORS_SIG_NODES);
    let mut leaf_adrs = *adrs;
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::ForsPrf);
    for (tree, &chosen) in indices.iter().enumerate() {
        let leaves = (0..1u32 << A)
            .map(|leaf| {
                let index = fors_leaf_index(tree, leaf);
                sk_adrs.set_tree_index(index);
                let sk = suite.prf(&sk_adrs, sk_seed);
                if leaf == chosen {
                    sig.push(*sk);
                }
                leaf_adrs.set_tree_height(0);
                leaf_adrs.set_tree_index(index);
                suite.f(&leaf_adrs, &sk)
            })
            .collect();
        let levels = merkle_levels(suite, leaves, adrs, fors_leaf_index(tree, 0));
        sig.extend(auth_path(&levels, chosen as usize));
    }
    sig
}

/// `fors_pkFromSig` (Algorithm 17).
fn fors_pk_from_sig(suite: &HashSuite, sig: &[Node], indices: &[u32], adrs: &Address) -> Node {
    let mut node_adrs = *adrs;
    let roots: Vec<Node> = sig
        .as_chunks::<{ 1 + A as usize }>()
        .0
        .iter()
        .zip(indices)
        .enumerate()
        .map(|(tree, (part, &chosen))| {
            let index = fors_leaf_index(tree, chosen);
            node_adrs.set_tree_height(0);
            node_adrs.set_tree_index(index);
            let leaf = suite.f(&node_adrs, &part[0]);
            climb(suite, leaf, index, &part[1..], &mut node_adrs)
        })
        .collect();
    suite.t(
        &adrs.with_type_keeping_key_pair(AddressType::ForsRoots),
        &roots,
    )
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

/// The FORS address under hypertree position `(tree, leaf)`.
fn fors_address(tree: u64, leaf: u32) -> Address {
    let mut adrs = Address::default();
    adrs.set_tree(tree);
    adrs.set_type_and_clear(AddressType::ForsTree);
    adrs.set_key_pair(leaf);
    adrs
}

/// `slh_sign_internal` (Algorithm 19) with `opt_rand = PK.seed`.
pub(super) fn sign_internal(key: &SlhKey, message: &[u8]) -> Result<Vec<Node>> {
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
pub(super) fn verify_internal(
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
    use super::super::N;
    use super::*;

    #[test]
    fn signature_layout_matches_fips_205_128s() {
        assert_eq!(SIGNATURE_NODES * N, 7856);
        assert_eq!(D * HP, 63);
        assert_eq!(MD_LEN, (K * A as usize).div_ceil(8));
    }

    #[test]
    fn base_2b_reads_big_endian_digits() {
        assert_eq!(base_2b(&[0xab, 0xcd], 4, 4), vec![0xa, 0xb, 0xc, 0xd]);
        assert_eq!(base_2b(&[0xab, 0xcd, 0xef], 12, 2), vec![0xabc, 0xdef]);
    }

    #[test]
    fn wots_checksum_is_left_aligned() {
        // All-zero digits: checksum 32 * 15 = 480 = 0x1e0, shifted left by 4.
        let digits = wots_digits(&[0u8; N]);
        assert_eq!(&digits[LEN1..], &[0x1, 0xe, 0x0]);
    }

    #[test]
    fn hypertree_path_peels_nine_bits_per_layer() {
        let path = hypertree_path((5 << HP) | 3, 7);
        assert_eq!(path[0], ((5 << HP) | 3, 7));
        assert_eq!(path[1], (5, 3));
        assert_eq!(path[2], (0, 5));
    }
}
