//! WOTS+ (FIPS 205 §5). The engine fixes n = 16 and lg w = 4, so the chain
//! counts are fixed.

use super::address::{Address, AddressType};
use super::{HashSuite, Node};
use zeroize::Zeroizing;

/// Winternitz base (lg w = 4) and the chain counts it implies.
const LGW: u32 = 4;
const W: u32 = 1 << LGW;
pub(super) const LEN1: usize = 32;
const LEN2: usize = 3;
/// Chains per WOTS+ key: message digits, then checksum digits.
pub(super) const LEN: usize = LEN1 + LEN2;

/// `base_2b` (Algorithm 4). The parameter sets use at most 12 bits per
/// digit. Read just enough bytes for the next digit, preserving the tail.
pub(super) fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    assert!((1..=24).contains(&b));
    assert!(out.len() * b as usize <= x.len() * 8);
    let mut bytes = x.iter();
    let (mut total, mut bits) = (0u32, 0u32);
    for digit in out {
        for _ in 0..b.saturating_sub(bits).div_ceil(8) {
            total = (total << 8) | u32::from(*bytes.next().expect("input length checked"));
            bits += 8;
        }
        bits -= b;
        *digit = total >> bits;
        total &= (1 << bits) - 1;
    }
}

/// The WOTS+ message digits followed by the checksum digits.
fn wots_digits(message: &Node) -> [u32; LEN] {
    let mut digits = [0; LEN];
    base_2b(message, LGW, &mut digits[..LEN1]);
    let checksum: u32 = digits[..LEN1].iter().map(|d| W - 1 - d).sum();
    // Left-align the 12-bit checksum in two bytes (Algorithm 7, line 7).
    let shifted = checksum << ((8 - (LEN2 as u32 * LGW) % 8) % 8);
    assert!(u16::try_from(shifted).is_ok());
    base_2b(&(shifted as u16).to_be_bytes(), LGW, &mut digits[LEN1..]);
    digits
}

/// `chain` (Algorithm 5): `steps` applications of `F` from position `start`.
fn chain<S: HashSuite>(suite: &S, x: &Node, start: u32, steps: u32, adrs: &mut Address) -> Node {
    // Chain links below a signed digit are secret. Bound their lifetime on
    // the caller's stack and on worker stacks alike.
    let mut tmp = Zeroizing::new(*x);
    for j in start..start + steps {
        adrs.set_hash(j);
        *tmp = suite.f(adrs, &tmp);
    }
    *tmp
}

/// The secret value of WOTS+ chain `i` under the key pair `adrs` names.
fn wots_secret<S: HashSuite>(
    suite: &S,
    sk_seed: &Node,
    adrs: &Address,
    i: usize,
) -> Zeroizing<Node> {
    let mut sk_adrs = adrs.with_type_keeping_key_pair(AddressType::WotsPrf);
    sk_adrs.set_chain(i as u32);
    suite.prf(&sk_adrs, sk_seed)
}

/// Compresses the chain ends into a WOTS+ public key.
fn wots_compress<S: HashSuite>(suite: &S, ends: &[Node], adrs: &Address) -> Node {
    suite.t(&adrs.with_type_keeping_key_pair(AddressType::WotsPk), ends)
}

/// `wots_pkGen` (Algorithm 6).
pub(super) fn wots_pk_gen<S: HashSuite>(suite: &S, sk_seed: &Node, adrs: &Address) -> Node {
    let mut chain_adrs = *adrs;
    let ends: [Node; LEN] = std::array::from_fn(|i| {
        let sk = wots_secret(suite, sk_seed, adrs, i);
        chain_adrs.set_chain(i as u32);
        chain(suite, &sk, 0, W - 1, &mut chain_adrs)
    });
    wots_compress(suite, &ends, adrs)
}

/// `wots_sign` (Algorithm 7). Write into the final signature buffer.
pub(super) fn wots_sign<S: HashSuite>(
    suite: &S,
    message: &Node,
    sk_seed: &Node,
    adrs: &Address,
    sig: &mut [Node],
) {
    assert_eq!(sig.len(), LEN);
    let mut chain_adrs = *adrs;
    for (i, digit) in wots_digits(message).into_iter().enumerate() {
        let sk = wots_secret(suite, sk_seed, adrs, i);
        chain_adrs.set_chain(i as u32);
        sig[i] = chain(suite, &sk, 0, digit, &mut chain_adrs);
    }
}

/// `wots_pkFromSig` (Algorithm 8).
pub(super) fn wots_pk_from_sig<S: HashSuite>(
    suite: &S,
    sig: &[Node],
    message: &Node,
    adrs: &Address,
) -> Node {
    assert_eq!(sig.len(), LEN);
    let mut chain_adrs = *adrs;
    let digits = wots_digits(message);
    let ends: [Node; LEN] = std::array::from_fn(|i| {
        let start = digits[i];
        chain_adrs.set_chain(i as u32);
        chain(suite, &sig[i], start, W - 1 - start, &mut chain_adrs)
    });
    wots_compress(suite, &ends, adrs)
}

#[cfg(test)]
#[path = "../../tests/unit/slh/wots.rs"]
mod tests;
