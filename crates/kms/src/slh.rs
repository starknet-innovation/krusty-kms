//! SLH-DSA (FIPS 205) at NIST category 1, over the BLAKE2s hash suite of
//! `pq_account`.
//!
//! Follows FIPS 205 Algorithms 1–20 with n = 16 and lg w = 4. [`Params`] holds
//! the numbers of a parameter set; 128s is the only one.
//!
//! Signing is deterministic: `opt_rand = PK.seed` (FIPS 205 §9.2).

pub(crate) mod address;
mod fors;
mod tree;
mod wots;

use crate::pq_account::hash::{h_msg, prf_msg, HashSuite};
use krusty_kms_common::Result;
use zeroize::Zeroizing;

/// Security parameter `n`: bytes per hash value.
pub(crate) const N: usize = 16;

/// One `n`-byte value: a tree node, a chain value or a signature element.
pub(crate) type Node = [u8; N];

/// Bytes of a key generation seed, `SK.seed || SK.prf || PK.seed`.
pub(crate) const SEED_LEN: usize = 3 * N;

/// The longest `H_msg` output of the supported parameter sets.
const MAX_DIGEST_LEN: usize = 30;

// The limits the engine's integer arithmetic relies on, for every supported
// set: a set that breaks one does not compile.
const _: () = {
    let sets = [Params::S128];
    let mut i = 0;
    while i < sets.len() {
        let set = &sets[i];
        // `select`'s digest buffer, and `split_digest`'s tree and leaf.
        assert!(set.digest_len() <= MAX_DIGEST_LEN);
        assert!(set.tree_bits() < 64 && set.tree_len() <= 8);
        assert!(set.hp < 32 && set.leaf_len() <= 4);
        // `base_2b` holds up to `a + 7` bits in a `u32`, and a FORS leaf's
        // global index `tree << a | leaf` is a `u32`.
        assert!(set.a <= 24 && ((set.k as u64) << set.a) <= u32::MAX as u64);
        // `Address::l1_bytes` packs the layer, the key pair (a leaf of an XMSS
        // tree) and the chain or height into 16 bits each.
        assert!(set.d <= 1 << 16 && set.hp <= 16 && set.a < 1 << 16);
        assert!(wots::LEN < 1 << 16);
        i += 1;
    }
};

/// The numbers of one parameter set (FIPS 205 Table 2).
pub(crate) struct Params {
    /// Hypertree layers `d`.
    d: u32,
    /// Height `h'` of each XMSS tree; the hypertree's height is `d * h'`.
    hp: u32,
    /// FORS trees `k`.
    k: usize,
    /// FORS tree height `a`.
    a: u32,
}

impl Params {
    /// SLH-DSA-128s: h = 63, d = 7, h' = 9, a = 12, k = 14, m = 30.
    pub(crate) const S128: Self = Self {
        d: 7,
        hp: 9,
        k: 14,
        a: 12,
    };

    /// Bytes of `H_msg` output that select the FORS indices.
    const fn md_len(&self) -> usize {
        (self.k * self.a as usize).div_ceil(8)
    }

    /// Bits of the hypertree tree index, `h - h'`.
    const fn tree_bits(&self) -> u32 {
        (self.d - 1) * self.hp
    }

    const fn tree_len(&self) -> usize {
        self.tree_bits().div_ceil(8) as usize
    }

    const fn leaf_len(&self) -> usize {
        self.hp.div_ceil(8) as usize
    }

    /// `m`, the bytes `H_msg` yields.
    pub(crate) const fn digest_len(&self) -> usize {
        self.md_len() + self.tree_len() + self.leaf_len()
    }

    const fn fors_sig_nodes(&self) -> usize {
        self.k * (1 + self.a as usize)
    }

    const fn xmss_sig_nodes(&self) -> usize {
        wots::LEN + self.hp as usize
    }

    /// `R || SIG_FORS || SIG_HT` in nodes: 491 for 128s.
    pub(crate) const fn signature_nodes(&self) -> usize {
        1 + self.fors_sig_nodes() + self.d as usize * self.xmss_sig_nodes()
    }
}

/// A key pair. The secret parts wipe on drop.
pub(crate) struct SecretKey {
    sk_seed: Zeroizing<Node>,
    sk_prf: Zeroizing<Node>,
    pk_seed: Node,
    pk_root: Node,
}

impl SecretKey {
    /// `slh_keygen_internal` (FIPS 205 Algorithm 18) from
    /// `SK.seed || SK.prf || PK.seed`.
    pub(crate) fn from_seed(params: &Params, seed: &[u8; SEED_LEN]) -> Result<Self> {
        let mut sk_seed = Zeroizing::new([0u8; N]);
        let mut sk_prf = Zeroizing::new([0u8; N]);
        let mut pk_seed = [0u8; N];
        sk_seed.copy_from_slice(&seed[..N]);
        sk_prf.copy_from_slice(&seed[N..2 * N]);
        pk_seed.copy_from_slice(&seed[2 * N..]);
        let pk_root = tree::public_root(params, &HashSuite::new(&pk_seed)?, &sk_seed);
        Ok(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }

    /// `PK.seed`, the public half's hash salt.
    pub(crate) fn pk_seed(&self) -> &Node {
        &self.pk_seed
    }

    /// `PK.root`, the root of the top tree.
    pub(crate) fn pk_root(&self) -> &Node {
        &self.pk_root
    }
}

/// The FORS indices and the hypertree (tree, leaf) an `H_msg` digest selects
/// (Algorithm 19 lines 6–10).
fn split_digest(params: &Params, digest: &[u8]) -> (Vec<u32>, (u64, u32)) {
    let be = |bytes: &[u8]| bytes.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let (md, rest) = digest.split_at(params.md_len());
    let (tree_bytes, leaf_bytes) = rest.split_at(params.tree_len());
    let indices = wots::base_2b(md, params.a, params.k);
    let tree = be(tree_bytes) & ((1 << params.tree_bits()) - 1);
    let leaf = (be(leaf_bytes) & ((1 << params.hp) - 1)) as u32;
    (indices, (tree, leaf))
}

/// The message digest's selection for `message` under randomizer `r`.
fn select(
    params: &Params,
    r: &Node,
    pk_seed: &Node,
    pk_root: &Node,
    message: &[u8],
) -> (Vec<u32>, (u64, u32)) {
    let mut digest = [0u8; MAX_DIGEST_LEN];
    let digest = &mut digest[..params.digest_len()];
    h_msg(r, pk_seed, pk_root, message, digest);
    split_digest(params, digest)
}

/// `slh_sign_internal` (Algorithm 19) with `opt_rand = PK.seed`.
pub(crate) fn sign_internal(params: &Params, key: &SecretKey, message: &[u8]) -> Result<Vec<Node>> {
    let suite = HashSuite::new(&key.pk_seed)?;
    let r = prf_msg(&key.sk_prf, &key.pk_seed, message)?;
    let (indices, (tree, leaf)) = select(params, &r, &key.pk_seed, &key.pk_root, message);
    let adrs = fors::fors_address(tree, leaf);
    let fors_sig = fors::fors_sign(params, &suite, &indices, &key.sk_seed, &adrs);
    let fors_pk = fors::fors_pk_from_sig(params, &suite, &fors_sig, &indices, &adrs);
    let mut sig = Vec::with_capacity(params.signature_nodes());
    sig.push(r);
    sig.extend(fors_sig);
    sig.extend(tree::ht_sign(
        params,
        &suite,
        &fors_pk,
        &key.sk_seed,
        tree,
        leaf,
    ));
    Ok(sig)
}

/// `slh_verify_internal` (Algorithm 20).
pub(crate) fn verify_internal(
    params: &Params,
    pk_seed: &Node,
    pk_root: &Node,
    message: &[u8],
    sig: &[Node],
) -> Result<bool> {
    if sig.len() != params.signature_nodes() {
        return Ok(false);
    }
    let suite = HashSuite::new(pk_seed)?;
    let (r, rest) = sig.split_at(1);
    let (fors_sig, ht_sig) = rest.split_at(params.fors_sig_nodes());
    let (indices, position) = select(params, &r[0], pk_seed, pk_root, message);
    let adrs = fors::fors_address(position.0, position.1);
    let fors_pk = fors::fors_pk_from_sig(params, &suite, fors_sig, &indices, &adrs);
    Ok(tree::ht_verify(
        params, &suite, &fors_pk, ht_sig, position, pk_root,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_fips_205_table_2() {
        assert_eq!(Params::S128.signature_nodes() * N, 7_856);
        assert_eq!(Params::S128.digest_len(), MAX_DIGEST_LEN);
        assert_eq!(Params::S128.d * Params::S128.hp, 63);
    }

    #[test]
    fn split_digest_reads_128s_fields() {
        // 21 bytes of FORS digest, 7 of tree (54 bits kept), 2 of leaf (9 bits kept).
        let mut digest = [0u8; MAX_DIGEST_LEN];
        digest[0] = 0xff;
        digest[1] = 0xf0;
        digest[21..].fill(0xff);
        let (indices, (tree, leaf)) = split_digest(&Params::S128, &digest);
        assert_eq!(indices.len(), 14);
        assert_eq!(indices[0], 0xfff);
        assert_eq!(indices[1], 0);
        assert_eq!(tree, (1 << 54) - 1);
        assert_eq!(leaf, 0x1ff);
    }
}
