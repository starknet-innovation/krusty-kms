//! Check the block-level implementation against the ordinary SHA-256 API.
//! Inputs are public test bytes. NIST vectors cover the complete signature.

use super::*;
use crate::slh::address::AddressType;

#[test]
fn seeded_tweaks_match_full_hashes_across_block_boundaries() {
    let pk_seed = [0x11; N];
    let suite = Sha2Suite::new(&pk_seed).unwrap();
    let mut address = Address::default();
    address.set_layer(2);
    address.set_tree(0x0102_0304_0506_0708);
    address.set_type_and_clear(AddressType::WotsPk);
    address.set_key_pair(0x1ff);
    address.set_chain(0x22);
    address.set_hash(9);
    let compressed = [
        2u8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 1, 255, 0, 0, 0, 34, 0, 0, 0, 9,
    ];
    let digest = |input: &[u8]| {
        Sha256::new()
            .chain_update(pk_seed)
            .chain_update([0; 48])
            .chain_update(compressed)
            .chain_update(input)
            .finalize()
    };

    let nodes: [Node; 35] = std::array::from_fn(|i| [i as u8; N]);
    let (left, right) = (&nodes[0], &nodes[1]);
    assert_eq!(suite.f(&address, left), digest(left)[..N]);
    assert_eq!(*suite.prf(&address, right), digest(right)[..N]);
    assert_eq!(
        suite.h(&address, left, right),
        digest(nodes[..2].as_flattened())[..N]
    );
    // Includes the FORS root counts for both parameter sets and all 35
    // WOTS+ chain ends. Reusing the same suite must never carry state over.
    for count in 1..=nodes.len() {
        let input = &nodes[..count];
        assert_eq!(suite.t(&address, input), digest(input.as_flattened())[..N]);
    }
}
