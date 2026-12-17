//! Merkle trees, XMSS and the hypertree (FIPS 205 §6 and §7).
//!
//! Each XMSS tree in a signature is built once, leaves first. Read the
//! authentication path off the levels. The recursive `xmss_node` of the
//! standard computes the same nodes.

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
/// of scratch per active tree. No tree survives the call.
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
    if S::PARALLEL_TREES && leaves.len() == 1 << Params::S128.hp {
        use rayon::prelude::*;
        // At most 32 groups per layer, each owning a disjoint leaf range.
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

#[derive(Clone, Copy, Default)]
struct Layer {
    address: Address,
    leaf: u32,
}

impl Layer {
    fn wots_address(&self) -> Address {
        let mut adrs = self.address;
        adrs.set_type_and_clear(AddressType::WotsHash);
        adrs.set_key_pair(self.leaf);
        adrs
    }
}

/// `ht_sign` (Algorithm 12). The wire layout is WOTS₀, path₀, WOTS₁,
/// path₁, …, WOTSₙ, pathₙ. Only WOTS₀ signs the FORS public key. For
/// every i after that, WOTSᵢ signs the root computed alongside pathᵢ₋₁.
/// Give those adjacent outputs to the same worker. The last chunk is
/// just the top path. No root array or serial pass over all layers.
pub(super) fn ht_sign<S: HashSuite>(
    params: &Params,
    suite: &S,
    sign_fors: impl FnOnce() -> Node + Send,
    sk_seed: &Node,
    position: (u64, u32),
    sig: &mut [Node],
) {
    let width = params.xmss_sig_nodes();
    let mut scratch = [Layer::default(); super::MAX_LAYERS];
    let layers = &mut scratch[..params.d as usize];
    assert_eq!(sig.len(), layers.len() * width);
    let path = hypertree_path(params, position.0, position.1);
    for (i, (layer, (tree, leaf))) in layers.iter_mut().zip(path).enumerate() {
        layer.address.set_layer(i as u32);
        layer.address.set_tree(tree);
        layer.leaf = leaf;
    }
    let (first, rest) = sig.split_at_mut(LEN);
    // Once the message digest has chosen the position, all path work
    // is independent of the FORS signature which feeds the first WOTS.
    let sign_first = || {
        wots_sign(
            suite,
            &sign_fors(),
            sk_seed,
            &layers[0].wots_address(),
            first,
        )
    };
    let build = |(i, chunk): (usize, &mut [Node])| {
        let layer = &layers[i];
        let (path, signature) = chunk.split_at_mut(params.hp as usize);
        let root = xmss_root(suite, sk_seed, &layer.address, layer.leaf, path);
        if let Some(next) = layers.get(i + 1) {
            wots_sign(suite, &root, sk_seed, &next.wots_address(), signature);
        }
    };
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    if S::PARALLEL_TREES {
        use rayon::prelude::*;
        rayon::join(sign_first, || {
            rest.par_chunks_mut(width).enumerate().for_each(build)
        });
        return;
    }
    sign_first();
    rest.chunks_mut(width).enumerate().for_each(build);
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
