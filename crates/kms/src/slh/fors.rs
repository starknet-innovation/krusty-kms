//! FORS (FIPS 205 §8): the few-time signature that signs the message digest.

use super::address::{Address, AddressType};
use super::tree::{auth_path, climb, merkle_levels};
use super::{Node, A, FORS_SIG_NODES};
use crate::pq_account::hash::HashSuite;

/// The global index of leaf `leaf` of FORS tree `tree`.
fn fors_leaf_index(tree: usize, leaf: u32) -> u32 {
    ((tree as u32) << A) + leaf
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
    suite: &HashSuite,
    indices: &[u32],
    sk_seed: &Node,
    adrs: &Address,
) -> Vec<Node> {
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
pub(super) fn fors_pk_from_sig(
    suite: &HashSuite,
    sig: &[Node],
    indices: &[u32],
    adrs: &Address,
) -> Node {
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
