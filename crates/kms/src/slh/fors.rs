//! FORS (FIPS 205 §8).

use super::address::{Address, AddressType};
use super::tree::climb;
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

/// `fors_node` (Algorithm 15), iteratively. A leaf with j trailing ones
/// in its local index completes j pairs. At each of those heights the
/// left child is already in `pending`. Store only the root of each pair.
/// The last leaf completes the subtree. Every hash uses the global index.
fn subtree_root<S: HashSuite>(
    suite: &S,
    sk_seed: &Node,
    mut adrs: Address,
    index: u32,
    height: u32,
) -> Node {
    assert!((height as usize) < super::MAX_FORS_HEIGHT);
    let mut pending = [[0; super::N]; super::MAX_FORS_HEIGHT];
    let mut secret = adrs.with_type_keeping_key_pair(AddressType::ForsPrf);
    for local in 0u32..1 << height {
        let leaf = (index << height) + local;
        secret.set_tree_index(leaf);
        adrs.set_tree_height(0);
        adrs.set_tree_index(leaf);
        let mut node = suite.f(&adrs, &suite.prf(&secret, sk_seed));
        let pairs = local.trailing_ones() as usize;
        for (level, left) in pending[..pairs].iter().enumerate() {
            adrs.set_tree_height(level as u32 + 1);
            adrs.set_tree_index(leaf >> (level + 1));
            node = suite.h(&adrs, left, &node);
        }
        pending[pairs] = node;
    }
    pending[height as usize]
}

/// `fors_sign` (Algorithm 16). The sibling subtrees partition all leaves
/// except the revealed one. Each tree writes a disjoint signature chunk.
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
    let width = 1 + params.a as usize;
    let sign = |(tree, part): (usize, &mut [Node])| {
        let leaf = fors_leaf_index(params, tree, indices[tree]);
        let mut secret = adrs.with_type_keeping_key_pair(AddressType::ForsPrf);
        secret.set_tree_index(leaf);
        part[0] = *suite.prf(&secret, sk_seed);
        for (height, sibling) in part[1..].iter_mut().enumerate() {
            let index = (leaf >> height) ^ 1;
            *sibling = subtree_root(suite, sk_seed, *adrs, index, height as u32);
        }
    };
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    if S::PARALLEL_TREES {
        use rayon::prelude::*;
        sig.par_chunks_exact_mut(width).enumerate().for_each(sign);
        return;
    }
    sig.chunks_exact_mut(width).enumerate().for_each(sign);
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
