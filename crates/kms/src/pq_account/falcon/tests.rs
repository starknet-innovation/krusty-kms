use super::*;

fn sample_poly(seed: u32) -> Poly {
    let mut state = seed;
    core::array::from_fn(|_| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        ((state >> 8) % Q) as u16
    })
}

#[test]
fn packing_round_trips_and_rejects_non_canonical_halves() {
    let poly = sample_poly(7);
    let packed = pack(&poly);
    assert_eq!(packed.len(), PACKED_FELTS);
    assert_eq!(unpack(&packed), Some(poly));
    let max: Poly = [(Q - 1) as u16; DEGREE];
    assert_eq!(unpack(&pack(&max)), Some(max));

    // A low half one past its nine digits, and a non-zero high half in the last felt.
    let q9 = (0..DIGITS_PER_HALF).fold(1u128, |acc, _| acc * u128::from(Q));
    let mut overflow = packed.clone();
    overflow[0] = Felt::from(q9);
    assert_eq!(unpack(&overflow), None);
    let mut tail = packed;
    tail[PACKED_FELTS - 1] += Felt::from(1u128 << 64) * Felt::from(1u128 << 64);
    assert_eq!(unpack(&tail), None);
}

#[test]
fn ntt_turns_negacyclic_products_into_pointwise_products() {
    let (a, b) = (sample_poly(1), sample_poly(2));
    let (a_ntt, b_ntt, ab_ntt) = (ntt(&a), ntt(&b), ntt(&negacyclic_mul(&a, &b)));
    for j in 0..DEGREE {
        assert_eq!(
            u32::from(a_ntt[j]) * u32::from(b_ntt[j]) % Q,
            u32::from(ab_ntt[j])
        );
    }
}

#[test]
fn roots_are_distinct_roots_of_x512_plus_one() {
    let mut seen = std::collections::HashSet::new();
    for &root in &roots::ROOTS {
        let power = (0..DEGREE).fold(1u64, |acc, _| acc * u64::from(root) % u64::from(Q));
        assert_eq!(power, u64::from(Q - 1));
        assert!(seen.insert(root));
    }
}

#[test]
fn salts_at_or_above_two_to_the_160_are_rejected() {
    assert!(salt_bytes(&Felt::from(1u128 << 100)).is_some());
    let two_160 = Felt::from(1u128 << 80) * Felt::from(1u128 << 80);
    assert!(salt_bytes(&(two_160 - Felt::ONE)).is_some());
    assert!(salt_bytes(&two_160).is_none());
}
