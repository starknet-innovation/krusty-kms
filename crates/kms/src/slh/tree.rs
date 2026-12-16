//! Merkle trees, XMSS and the hypertree (FIPS 205 §6 and §7).
//!
//! Each tree a signature needs is built once, leaves first, and its
//! authentication path read off the levels; that computes every node exactly
//! once, the same nodes the recursive `xmss_node` of the standard computes.

use super::address::{Address, AddressType};
use super::wots::{wots_pk_from_sig, wots_pk_gen, wots_sign, LEN};
use super::{HashSuite, Node, Params};

/// Every level of a Merkle tree, leaves first. `adrs` carries the tree's
/// type and position; `first_leaf` is the global index of its first leaf (a
/// FORS tree's offset, 0 for XMSS), so level `z` node `u` has index
/// `(first_leaf >> z) + u`.
pub(super) fn merkle_levels<S: HashSuite>(
    suite: &S,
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
pub(super) fn auth_path(levels: &[Vec<Node>], leaf: usize) -> Vec<Node> {
    levels[..levels.len() - 1]
        .iter()
        .enumerate()
        .map(|(j, level)| level[(leaf >> j) ^ 1])
        .collect()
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
fn xmss_levels<S: HashSuite>(
    params: &Params,
    suite: &S,
    sk_seed: &Node,
    adrs: &Address,
) -> Vec<Vec<Node>> {
    let mut leaf_adrs = *adrs;
    leaf_adrs.set_type_and_clear(AddressType::WotsHash);
    let leaves = (0..1u32 << params.hp)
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
pub(super) fn public_root<S: HashSuite>(params: &Params, suite: &S, sk_seed: &Node) -> Node {
    let mut adrs = Address::default();
    adrs.set_layer(params.d - 1);
    let levels = xmss_levels(params, suite, sk_seed, &adrs);
    levels[params.hp as usize][0]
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
fn hypertree_path(params: &Params, mut tree: u64, mut leaf: u32) -> Vec<(u64, u32)> {
    (0..params.d)
        .map(|_| {
            let here = (tree, leaf);
            leaf = (tree & ((1 << params.hp) - 1)) as u32;
            tree >>= params.hp;
            here
        })
        .collect()
}

/// `ht_sign` (Algorithm 12), using each tree's computed root as the message
/// of the layer above.
pub(super) fn ht_sign<S: HashSuite>(
    params: &Params,
    suite: &S,
    message: &Node,
    sk_seed: &Node,
    tree: u64,
    leaf: u32,
) -> Vec<Node> {
    let mut sig = Vec::with_capacity(params.d as usize * params.xmss_sig_nodes());
    let mut signed = *message;
    for (layer, (tree, leaf)) in (0u32..).zip(hypertree_path(params, tree, leaf)) {
        let mut adrs = Address::default();
        adrs.set_layer(layer);
        adrs.set_tree(tree);
        let levels = xmss_levels(params, suite, sk_seed, &adrs);
        let mut wots_adrs = adrs;
        wots_adrs.set_type_and_clear(AddressType::WotsHash);
        wots_adrs.set_key_pair(leaf);
        sig.extend(wots_sign(suite, &signed, sk_seed, &wots_adrs));
        sig.extend(auth_path(&levels, leaf as usize));
        signed = levels[params.hp as usize][0];
    }
    sig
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
    for ((layer, (tree, leaf)), xmss_sig) in (0u32..)
        .zip(hypertree_path(params, position.0, position.1))
        .zip(sig.chunks_exact(params.xmss_sig_nodes()))
    {
        let mut adrs = Address::default();
        adrs.set_layer(layer);
        adrs.set_tree(tree);
        node = xmss_pk_from_sig(suite, leaf, xmss_sig, &node, &adrs);
    }
    node == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hypertree_path_peels_the_tree_height_per_layer() {
        let hp = Params::S128.hp;
        let path = hypertree_path(&Params::S128, (5 << hp) | 3, 7);
        assert_eq!(path.len(), 7);
        assert_eq!(path[0], ((5 << hp) | 3, 7));
        assert_eq!(path[1], (5, 3));
        assert_eq!(path[2], (0, 5));
    }

    #[test]
    fn hypertree_path_reaches_the_top_layer_of_128f() {
        // A 63-bit tree index of all ones: every layer above the first reads
        // its leaf from three of those bits, and the top tree is tree 0.
        let params = &Params::F128;
        let path = hypertree_path(params, (1 << 63) - 1, 5);
        assert_eq!(path.len(), 22);
        assert_eq!(path[0], ((1 << 63) - 1, 5));
        assert_eq!(path[1], ((1 << 60) - 1, 7));
        assert_eq!(path[21], (0, 7));
    }
}
