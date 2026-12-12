//! FORS (FIPS 205 §8).

use super::address::{Address, AddressType};
use super::tree::{auth_path, climb, merkle_levels};
use super::{Node, Params};
use crate::pq_account::hash::HashSuite;

/// The global index of leaf `leaf` of FORS tree `tree`.
fn fors_leaf_index(params: &Params, tree: usize, leaf: u32) -> u32 {
    ((tree as u32) << params.a) + leaf
}

/// The FORS address under hypertree position `(tree, leaf)`.
pub(super) fn fors_address(tree: u64, leaf: u32) -> Address {
    let mut adrs = Address::default();
    adrs.set_tree(tree);
    adrs.set_type_and_clear(AddressType::ForsTree);
    adrs.set_key_pair(leaf);
    adrs
}

/// `fors_sign` (Algorithm 16): per tree, the revealed secret and its path.
pub(super) fn fors_sign(
    params: &Params,
    suite: &HashSuite,
    indices: &[u32],
    sk_seed: &Node,
    adrs: &Address,
) -> Vec<Node> {
    let mut sig = Vec::with_capacity(params.fors_sig_nodes());
    let mut leaf_adrs = *adrs;
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::ForsPrf);
    for (tree, &chosen) in indices.iter().enumerate() {
        let leaves = (0..1u32 << params.a)
            .map(|leaf| {
                let index = fors_leaf_index(params, tree, leaf);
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
        let levels = merkle_levels(suite, leaves, adrs, fors_leaf_index(params, tree, 0));
        sig.extend(auth_path(&levels, chosen as usize));
    }
    sig
}

/// `fors_pkFromSig` (Algorithm 17).
pub(super) fn fors_pk_from_sig(
    params: &Params,
    suite: &HashSuite,
    sig: &[Node],
    indices: &[u32],
    adrs: &Address,
) -> Node {
    let mut node_adrs = *adrs;
    let roots: Vec<Node> = sig
        .chunks_exact(1 + params.a as usize)
        .zip(indices)
        .enumerate()
        .map(|(tree, (part, &chosen))| {
            let index = fors_leaf_index(params, tree, chosen);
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
