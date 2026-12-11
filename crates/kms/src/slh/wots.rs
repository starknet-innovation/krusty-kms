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

/// `base_2b` (Algorithm 4): `out_len` big-endian `b`-bit digits of `x`.
pub(super) fn base_2b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let mut bytes = x.iter();
    let (mut total, mut bits) = (0u32, 0u32);
    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        while bits < b {
            total = (total << 8) | u32::from(*bytes.next().unwrap_or(&0));
            bits += 8;
        }
        bits -= b;
        out.push((total >> bits) & ((1 << b) - 1));
        total &= (1 << bits) - 1;
    }
    out
}

/// The WOTS+ message digits followed by the checksum digits.
pub(super) fn wots_digits(message: &Node) -> Vec<u32> {
    let mut digits = base_2b(message, LGW, LEN1);
    let checksum: u32 = digits.iter().map(|d| W - 1 - d).sum();
    // Left-align the 12-bit checksum in two bytes (Algorithm 7, line 7).
    let shifted = checksum << ((8 - (LEN2 as u32 * LGW) % 8) % 8);
    digits.extend(base_2b(&(shifted as u16).to_be_bytes(), LGW, LEN2));
    digits
}

/// `chain` (Algorithm 5): `steps` applications of `F` from position `start`.
fn chain<S: HashSuite>(suite: &S, x: &Node, start: u32, steps: u32, adrs: &mut Address) -> Node {
    let mut tmp = *x;
    for j in start..start + steps {
        adrs.set_hash(j);
        tmp = suite.f(adrs, &tmp);
    }
    tmp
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
    let ends: Vec<Node> = (0..LEN)
        .map(|i| {
            let sk = wots_secret(suite, sk_seed, adrs, i);
            chain_adrs.set_chain(i as u32);
            chain(suite, &sk, 0, W - 1, &mut chain_adrs)
        })
        .collect();
    wots_compress(suite, &ends, adrs)
}

/// `wots_sign` (Algorithm 7).
pub(super) fn wots_sign<S: HashSuite>(
    suite: &S,
    message: &Node,
    sk_seed: &Node,
    adrs: &Address,
) -> Vec<Node> {
    let mut chain_adrs = *adrs;
    wots_digits(message)
        .into_iter()
        .enumerate()
        .map(|(i, digit)| {
            let sk = wots_secret(suite, sk_seed, adrs, i);
            chain_adrs.set_chain(i as u32);
            chain(suite, &sk, 0, digit, &mut chain_adrs)
        })
        .collect()
}

/// `wots_pkFromSig` (Algorithm 8).
pub(super) fn wots_pk_from_sig<S: HashSuite>(
    suite: &S,
    sig: &[Node],
    message: &Node,
    adrs: &Address,
) -> Node {
    let mut chain_adrs = *adrs;
    let ends: Vec<Node> = wots_digits(message)
        .into_iter()
        .zip(sig)
        .enumerate()
        .map(|(i, (digit, value))| {
            chain_adrs.set_chain(i as u32);
            chain(suite, value, digit, W - 1 - digit, &mut chain_adrs)
        })
        .collect();
    wots_compress(suite, &ends, adrs)
}

#[cfg(test)]
mod tests {
    use super::super::N;
    use super::*;

    #[test]
    fn base_2b_reads_big_endian_digits() {
        assert_eq!(base_2b(&[0xab, 0xcd], 4, 4), vec![0xa, 0xb, 0xc, 0xd]);
        assert_eq!(base_2b(&[0xab, 0xcd, 0xef], 12, 2), vec![0xabc, 0xdef]);
    }

    #[test]
    fn wots_checksum_is_left_aligned() {
        // All-zero digits: checksum 32 * 15 = 480 = 0x1e0, shifted left by 4.
        let digits = wots_digits(&[0u8; N]);
        assert_eq!(&digits[LEN1..], &[0x1, 0xe, 0x0]);
    }
}
