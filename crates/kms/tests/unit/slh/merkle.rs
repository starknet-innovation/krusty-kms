//! The authentication path must open every leaf and preserve a FORS tree's global offset.
use super::{tree, HashSuite, Params, TestSuite, N};

#[test]
fn opening_any_leaf_recovers_the_same_root() {
    let suite = TestSuite::new(&[3; N]).unwrap();
    let address = super::fors::fors_address(3, 7);
    for height in [1, 3, 6, 9, 12] {
        let count = 1 << height;
        let leaves: Vec<_> = (0..count)
            .map(|i: u32| [i.to_le_bytes(); 4].concat().try_into().unwrap())
            .collect();
        let offset = 5 * count;
        let mut root = None;
        let trials: Vec<_> = if height <= 6 {
            (0..count).collect()
        } else {
            vec![0, 1, count / 2, count - 1]
        };
        for leaf in trials {
            let mut path = vec![[0; N]; height];
            let mut scratch = leaves.clone();
            let actual = tree::merkle_root(&suite, &address, offset, leaf, &mut scratch, &mut path);
            assert_eq!(actual, *root.get_or_insert(actual));
            let open = |i| {
                let mut adrs = address;
                tree::climb(&suite, leaves[leaf as usize], i, &path, &mut adrs)
            };
            assert_eq!(open(offset + leaf), actual);
            assert_ne!(open(leaf), actual);
        }
    }
}

#[test]
fn hypertree_path_peels_the_tree_height_per_layer() {
    for params in [Params::S128, Params::F128] {
        let hp = params.hp;
        let value = (5 << hp) | 3;
        let path: Vec<_> = tree::hypertree_path(&params, value, 7).collect();
        assert_eq!(path.len(), params.d as usize);
        assert_eq!(path[0], (value, 7));
        assert_eq!(path[1], (5, 3));
        assert_eq!(path[2], (0, 5));
        let max_tree = (1 << params.tree_bits()) - 1;
        let max_leaf = (1 << hp) - 1;
        let last = tree::hypertree_path(&params, max_tree, max_leaf).last();
        assert_eq!(last, Some((0, max_leaf)));
    }
}

#[test]
fn hypertree_path_reaches_the_top_layer_of_128f() {
    // Each layer after the first consumes three of the 63 tree bits.
    let path: Vec<_> = tree::hypertree_path(&Params::F128, (1 << 63) - 1, 5).collect();
    assert_eq!(path.len(), 22);
    assert_eq!(path[0], ((1 << 63) - 1, 5));
    assert_eq!(path[1], ((1 << 60) - 1, 7));
    assert_eq!(path[21], (0, 7));
}
