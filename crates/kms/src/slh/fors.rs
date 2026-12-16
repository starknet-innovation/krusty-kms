//! FORS (FIPS 205 §8).

use super::address::{Address, AddressType};
use super::tree::{climb, merkle_root};
use super::{HashSuite, Node, Params};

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
pub(super) fn fors_sign<S: HashSuite>(
    params: &Params,
    suite: &S,
    indices: &[u32],
    sk_seed: &Node,
    adrs: &Address,
    sig: &mut [Node],
) {
    assert_eq!(indices.len(), params.k);
    assert_eq!(sig.len(), params.fors_sig_nodes());
    // Reuse the largest level for every tree. On 128s this is 64 KiB, so
    // keep it off the caller's stack (including phones and WebAssembly).
    let mut leaves = vec![[0; super::N]; 1 << params.a];
    let mut leaf_adrs = *adrs;
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::ForsPrf);
    let chunks = sig.chunks_exact_mut(1 + params.a as usize);
    for (tree, (&chosen, part)) in indices.iter().zip(chunks).enumerate() {
        let start = fors_leaf_index(params, tree, 0);
        for (leaf, node) in leaves.iter_mut().enumerate() {
            let index = start + leaf as u32;
            sk_adrs.set_tree_index(index);
            let sk = suite.prf(&sk_adrs, sk_seed);
            if leaf == chosen as usize {
                part[0] = *sk;
            }
            leaf_adrs.set_tree_index(index);
            *node = suite.f(&leaf_adrs, &sk);
        }
        merkle_root(suite, adrs, start, chosen, &mut leaves, &mut part[1..]);
    }
}

/// `fors_pkFromSig` (Algorithm 17).
pub(super) fn fors_pk_from_sig<S: HashSuite>(
    params: &Params,
    suite: &S,
    sig: &[Node],
    indices: &[u32],
    adrs: &Address,
) -> Node {
    let mut node_adrs = *adrs;
    assert_eq!(indices.len(), params.k);
    assert_eq!(sig.len(), params.fors_sig_nodes());
    let mut roots = [[0; super::N]; super::MAX_FORS_TREES];
    let chunks = sig.chunks_exact(1 + params.a as usize);
    for (tree, (part, &chosen)) in chunks.zip(indices).enumerate() {
        let index = fors_leaf_index(params, tree, chosen);
        node_adrs.set_tree_height(0);
        node_adrs.set_tree_index(index);
        let leaf = suite.f(&node_adrs, &part[0]);
        roots[tree] = climb(suite, leaf, index, &part[1..], &mut node_adrs);
    }
    suite.t(
        &adrs.with_type_keeping_key_pair(AddressType::ForsRoots),
        &roots[..params.k],
    )
}
