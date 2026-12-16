//! Merkle trees, XMSS and the hypertree (FIPS 205 §6 and §7).
//!
//! Each tree a signature needs is built once, leaves first, and its
//! authentication path read off the levels; that computes every node exactly
//! once, the same nodes the recursive `xmss_node` of the standard computes.

use super::address::{Address, AddressType};
use super::wots::{wots_pk_from_sig, wots_pk_gen, wots_sign, LEN};
use super::{HashSuite, Node, Params};

/// Reduce a full tree in place. Before overwriting a level, copy the
/// selected leaf's sibling into the signature. Parent i overwrites slot i
/// only after its children 2i and 2i+1 have been read. FORS trees share a
/// global index space, so their first leaf is aligned to the tree width.
pub(super) fn merkle_root<S: HashSuite>(
    suite: &S,
    adrs: &Address,
    first_leaf: u32,
    selected: u32,
    nodes: &mut [Node],
    path: &mut [Node],
) -> Node {
    assert_eq!(nodes.len(), 1 << path.len());
    assert!((selected as usize) < nodes.len());
    assert_eq!(first_leaf as usize % nodes.len(), 0);
    let mut node_adrs = *adrs;
    for (level, sibling) in path.iter_mut().enumerate() {
        *sibling = nodes[((selected as usize) >> level) ^ 1];
        let height = level as u32 + 1;
        node_adrs.set_tree_height(height);
        for i in 0..nodes.len() >> height {
            node_adrs.set_tree_index((first_leaf >> height) + i as u32);
            nodes[i] = suite.h(&node_adrs, &nodes[2 * i], &nodes[2 * i + 1]);
        }
    }
    nodes[0]
}

/// Climbs from a leaf to its root along `auth` (Algorithm 11 lines 6–17 and
/// Algorithm 17 lines 6–17). `leaf` is the global leaf index.
pub(super) fn climb<S: HashSuite>(
    suite: &S,
    mut node: Node,
    leaf: u32,
    auth: &[Node],
    adrs: &mut Address,
) -> Node {
    for (j, sibling) in auth.iter().enumerate() {
        let j = j as u32;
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

/// The XMSS tree at this layer and tree address. 512 leaves need 8 KiB
/// of scratch, independent of the number of layers. No tree survives the call.
fn xmss_root<S: HashSuite>(
    suite: &S,
    sk_seed: &Node,
    adrs: &Address,
    selected: u32,
    path: &mut [Node],
) -> Node {
    let mut scratch = [[0; super::N]; 1 << super::MAX_XMSS_HEIGHT];
    let leaves = &mut scratch[..1 << path.len()];
    fill_leaves(suite, sk_seed, adrs, leaves);
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(AddressType::Tree);
    merkle_root(suite, &tree_adrs, 0, selected, leaves, path)
}

/// The leaf index determines the complete WOTS+ address. Workers borrow
/// the seed and write disjoint output slots. Reduction stays in index order.
fn fill_leaves<S: HashSuite>(suite: &S, sk_seed: &Node, adrs: &Address, leaves: &mut [Node]) {
    let compute = |(index, output): (usize, &mut Node)| {
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type_and_clear(AddressType::WotsHash);
        leaf_adrs.set_key_pair(index as u32);
        *output = wots_pk_gen(suite, sk_seed, &leaf_adrs);
    };
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    if S::PARALLEL_LEAVES && leaves.len() == 1 << Params::S128.hp {
        use rayon::prelude::*;
        // At most 32 groups per layer. The eight-leaf 128f trees stay serial.
        leaves
            .par_iter_mut()
            .enumerate()
            .with_min_len(16)
            .for_each(compute);
        return;
    }
    leaves.iter_mut().enumerate().for_each(compute);
}

/// The root of the top XMSS tree: `PK.root` (Algorithm 18).
pub(super) fn public_root<S: HashSuite>(params: &Params, suite: &S, sk_seed: &Node) -> Node {
    let mut adrs = Address::default();
    adrs.set_layer(params.d - 1);
    let mut path = [[0; super::N]; super::MAX_XMSS_HEIGHT];
    xmss_root(suite, sk_seed, &adrs, 0, &mut path[..params.hp as usize])
}

/// `xmss_pkFromSig` (Algorithm 11).
fn xmss_pk_from_sig<S: HashSuite>(
    suite: &S,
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
pub(super) fn hypertree_path(
    params: &Params,
    mut tree: u64,
    mut leaf: u32,
) -> impl Iterator<Item = (u64, u32)> + '_ {
    (0..params.d).map(move |_| {
        let here = (tree, leaf);
        leaf = (tree & ((1 << params.hp) - 1)) as u32;
        tree >>= params.hp;
        here
    })
}

/// `ht_sign` (Algorithm 12). Each root becomes the next layer's message.
pub(super) fn ht_sign<S: HashSuite>(
    params: &Params,
    suite: &S,
    message: &Node,
    sk_seed: &Node,
    position: (u64, u32),
    sig: &mut [Node],
) {
    assert_eq!(sig.len(), params.d as usize * params.xmss_sig_nodes());
    let mut signed = *message;
    let positions = hypertree_path(params, position.0, position.1);
    let layers = sig.chunks_exact_mut(params.xmss_sig_nodes());
    for (layer, ((tree, leaf), output)) in positions.zip(layers).enumerate() {
        let mut adrs = Address::default();
        adrs.set_layer(layer as u32);
        adrs.set_tree(tree);
        let (wots_sig, path) = output.split_at_mut(LEN);
        let mut wots_adrs = adrs;
        wots_adrs.set_type_and_clear(AddressType::WotsHash);
        wots_adrs.set_key_pair(leaf);
        wots_sign(suite, &signed, sk_seed, &wots_adrs, wots_sig);
        signed = xmss_root(suite, sk_seed, &adrs, leaf, path);
    }
}

/// `ht_verify` (Algorithm 13).
pub(super) fn ht_verify<S: HashSuite>(
    params: &Params,
    suite: &S,
    message: &Node,
    sig: &[Node],
    position: (u64, u32),
    root: &Node,
) -> bool {
    let mut node = *message;
    for ((layer, (tree, leaf)), xmss_sig) in hypertree_path(params, position.0, position.1)
        .enumerate()
        .zip(sig.chunks_exact(params.xmss_sig_nodes()))
    {
        let mut adrs = Address::default();
        adrs.set_layer(layer as u32);
        adrs.set_tree(tree);
        node = xmss_pk_from_sig(suite, leaf, xmss_sig, &node, &adrs);
    }
    node == *root
}
