//! SLH-DSA (FIPS 205) at NIST category 1, generic over the hash suite that
//! instantiates its six functions.
//!
//! Follows FIPS 205 Algorithms 1–20 with n = 16 and lg w = 4. [`Params`] holds
//! the numbers of a parameter set (128s or 128f); a [`HashSuite`]
//! holds what differs between instantiations (which hash, how the address is
//! encoded, what frames each input). A [`SecretKey`] is tied to the suite and
//! the set it was made with, so it cannot sign under another. The callers are
//! `pq_account` (the account contract's BLAKE2s suite) and `l1_account`
//! (Starknet L1's schemes). `blake2s` holds what BLAKE2s suites share.
//!
//! Signing is deterministic: `opt_rand = PK.seed` (FIPS 205 §9.2).

pub(crate) mod address;
pub(crate) mod blake2s;
mod fors;
mod tree;
mod wots;

use address::Address;
use core::marker::PhantomData;
use krusty_kms_common::Result;
use sha2::digest::block_api::{Buffer, VariableOutputCore};
use sha2::digest::typenum::U32;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Finish a SHA-256 or BLAKE2s-256 tweak directly in a wiping buffer.
/// Both hash state and input buffer must still wipe after dependency or
/// feature changes. This also guards partial results during unwinding.
#[inline]
pub(crate) fn finish_256<C>(core: &mut C, buffer: &mut Buffer<C>) -> Zeroizing<[u8; 32]>
where
    C: VariableOutputCore<OutputSize = U32> + ZeroizeOnDrop,
    Buffer<C>: ZeroizeOnDrop,
{
    let mut digest = Zeroizing::new([0u8; 32]);
    core.finalize_variable_core(buffer, (&mut *digest).into());
    digest
}

/// Security parameter `n`: bytes per hash value.
pub(crate) const N: usize = 16;

/// One `n`-byte value: a tree node, a chain value or a signature element.
pub(crate) type Node = [u8; N];

/// Bytes of a key generation seed, `SK.seed || SK.prf || PK.seed`.
pub(crate) const SEED_LEN: usize = 3 * N;

/// The longest `H_msg` output of the supported parameter sets.
pub(crate) const MAX_DIGEST_LEN: usize = 34;

/// An `H_msg` output. A parameter set reads its first `m` bytes.
pub(crate) type MsgDigest = [u8; MAX_DIGEST_LEN];

// Fixed scratch bounds. A larger parameter set requires a memory review.
const MAX_XMSS_HEIGHT: usize = 9;
const MAX_LAYERS: usize = 22;
const MAX_FORS_TREES: usize = 33;
const MAX_FORS_HEIGHT: usize = 12;

// The limits the engine's integer arithmetic relies on, for every supported
// set: a set that breaks one does not compile.
const _: () = {
    let sets = [Params::S128, Params::F128];
    let mut i = 0;
    while i < sets.len() {
        let set = &sets[i];
        assert!(set.d as usize <= MAX_LAYERS && set.hp as usize <= MAX_XMSS_HEIGHT);
        assert!(set.k <= MAX_FORS_TREES && set.a as usize <= MAX_FORS_HEIGHT);
        // `MsgDigest`, and `split_digest`'s tree and leaf.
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
        // `Address::compressed_bytes` gives the layer one byte.
        assert!(set.d <= 1 << 8);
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

    /// SLH-DSA-128f: h = 66, d = 22, h' = 3, a = 6, k = 33, m = 34.
    pub(crate) const F128: Self = Self {
        d: 22,
        hp: 3,
        k: 33,
        a: 6,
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

    /// `R || SIG_FORS || SIG_HT` in nodes: 491 for 128s, 1,068 for 128f.
    pub(crate) const fn signature_nodes(&self) -> usize {
        1 + self.fors_sig_nodes() + self.d as usize * self.xmss_sig_nodes()
    }
}

/// One instantiation of FIPS 205's hash functions, bound to a `PK.seed`.
///
/// What the engine relies on, beyond each function computing what its name
/// says:
///
/// - `f`, `h`, `t`, `prf` and `h_msg` use the `pk_seed` given to
///   [`HashSuite::new`]; the engine does not pass it to them again.
///   `prf_msg` takes no `PK.seed` of its own. The engine passes `PK.seed` as
///   its `opt_rand`, which makes signing deterministic, and a suite must hash
///   `opt_rand` as given.
/// - `h_msg` fills the first `m` bytes of what it returns, for every `m` up
///   to [`MAX_DIGEST_LEN`]. A suite that left some at a constant would sign
///   and verify consistently, which no round-trip test sees: a suite's tests
///   pin its digest to an independent computation, at each `m` it is used
///   with.
/// - `prf` and `prf_msg` take secrets, and `prf` returns one. They run on
///   hash state that wipes on drop. `prf` builds its output in the wiping
///   buffer it returns, not in a plain value it then wraps.
pub(crate) trait HashSuite: Sized + Sync {
    /// Only the L1 suites distribute independent subtrees across native workers.
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    const PARALLEL_TREES: bool = false;

    /// The suite for the key with public seed `pk_seed`.
    fn new(pk_seed: &Node) -> Result<Self>;
    /// `F`, the WOTS+ chain and FORS leaf hash.
    fn f(&self, adrs: &Address, m: &Node) -> Node;
    /// `H`, the Merkle node hash.
    fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node;
    /// `T_l` over `l` concatenated nodes.
    fn t(&self, adrs: &Address, nodes: &[Node]) -> Node;
    /// `PRF`, a WOTS+ or FORS secret value. Secret: returned wiped-on-drop.
    fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node>;
    /// `PRF_msg`, the randomizer `R`.
    fn prf_msg(&self, sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Result<Node>;
    /// `H_msg`, the digest that selects the FORS indices and the hypertree
    /// leaf: the parameter set's `m` bytes, at the start of the buffer.
    fn h_msg(&self, r: &Node, pk_root: &Node, message: &[u8], m: usize) -> MsgDigest;
}

/// A key pair under the hash suite `S` and one parameter set. The secret
/// parts wipe on drop.
pub(crate) struct SecretKey<S: HashSuite> {
    params: &'static Params,
    sk_seed: Zeroizing<Node>,
    sk_prf: Zeroizing<Node>,
    pk_seed: Node,
    pk_root: Node,
    suite: PhantomData<fn() -> S>,
}

impl<S: HashSuite> SecretKey<S> {
    /// `slh_keygen_internal` (FIPS 205 Algorithm 18) from
    /// `SK.seed || SK.prf || PK.seed`.
    ///
    /// # Errors
    ///
    /// If `S` cannot be set up.
    pub(crate) fn from_seed(params: &'static Params, seed: &[u8; SEED_LEN]) -> Result<Self> {
        let mut sk_seed = Zeroizing::new([0u8; N]);
        let mut sk_prf = Zeroizing::new([0u8; N]);
        let mut pk_seed = [0u8; N];
        sk_seed.copy_from_slice(&seed[..N]);
        sk_prf.copy_from_slice(&seed[N..2 * N]);
        pk_seed.copy_from_slice(&seed[2 * N..]);
        let pk_root = tree::public_root(params, &S::new(&pk_seed)?, &sk_seed);
        Ok(Self {
            params,
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
            suite: PhantomData,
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

    /// `slh_sign_internal` (Algorithm 19) with `opt_rand = PK.seed`, under
    /// the suite and the set the key was made with.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<Node>>> {
        let mut sig = Zeroizing::new(vec![[0; N]; self.params.signature_nodes()]);
        self.sign_into(message, &mut sig)?;
        Ok(sig)
    }

    /// Sign directly after a caller-supplied envelope. The prefix and
    /// signature share one wiping allocation, including during unwinding.
    pub(crate) fn sign_prefixed<const HEADER: usize>(
        &self,
        message: &[u8],
        prefix: &[u8; HEADER],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut bytes = Zeroizing::new(vec![0; HEADER + self.params.signature_nodes() * N]);
        let (header, signature) = bytes.split_at_mut(HEADER);
        header.copy_from_slice(prefix);
        let (nodes, rest) = signature.as_chunks_mut::<N>();
        assert!(rest.is_empty());
        self.sign_into(message, nodes)?;
        Ok(bytes)
    }

    // Private so every call above supplies an exactly sized, guarded buffer.
    fn sign_into(&self, message: &[u8], sig: &mut [Node]) -> Result<()> {
        let params = self.params;
        assert_eq!(sig.len(), params.signature_nodes());
        let suite = S::new(&self.pk_seed)?;
        let r = suite.prf_msg(&self.sk_prf, &self.pk_seed, message)?;
        let mut indices = [0; MAX_FORS_TREES];
        let indices = &mut indices[..params.k];
        let position = select(params, &suite, &r, &self.pk_root, message, indices);
        let adrs = fors::fors_address(position.0, position.1);
        sig[0] = r;
        let (fors, ht) = sig[1..].split_at_mut(params.fors_sig_nodes());
        let sign_fors = || {
            fors::fors_sign(params, &suite, indices, &self.sk_seed, &adrs, fors);
            fors::fors_pk_from_sig(params, &suite, fors, indices, &adrs)
        };
        tree::ht_sign(params, &suite, sign_fors, &self.sk_seed, position, ht);
        Ok(())
    }
}

/// The FORS indices and the hypertree (tree, leaf) an `H_msg` digest selects
/// (Algorithm 19 lines 6–10).
fn split_digest(params: &Params, digest: &[u8], indices: &mut [u32]) -> (u64, u32) {
    assert_eq!(digest.len(), params.digest_len());
    assert_eq!(indices.len(), params.k);
    let be = |bytes: &[u8]| bytes.iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    let (md, rest) = digest.split_at(params.md_len());
    let (tree_bytes, leaf_bytes) = rest.split_at(params.tree_len());
    wots::base_2b(md, params.a, indices);
    let tree = be(tree_bytes) & ((1 << params.tree_bits()) - 1);
    let leaf = (be(leaf_bytes) & ((1 << params.hp) - 1)) as u32;
    (tree, leaf)
}

/// The message digest's selection for `message` under randomizer `r`.
fn select<S: HashSuite>(
    params: &Params,
    suite: &S,
    r: &Node,
    pk_root: &Node,
    message: &[u8],
    indices: &mut [u32],
) -> (u64, u32) {
    let m = params.digest_len();
    let digest = suite.h_msg(r, pk_root, message, m);
    split_digest(params, &digest[..m], indices)
}

/// `slh_verify_internal` (Algorithm 20).
///
/// # Errors
///
/// If `S` cannot be set up.
/// A signature that does not verify, of any length, is `Ok(false)`.
pub(crate) fn verify_internal<S: HashSuite>(
    params: &Params,
    pk_seed: &Node,
    pk_root: &Node,
    message: &[u8],
    sig: &[Node],
) -> Result<bool> {
    if sig.len() != params.signature_nodes() {
        return Ok(false);
    }
    let suite = S::new(pk_seed)?;
    let (r, rest) = sig.split_at(1);
    let (fors_sig, ht_sig) = rest.split_at(params.fors_sig_nodes());
    let mut indices = [0; MAX_FORS_TREES];
    let indices = &mut indices[..params.k];
    let position = select(params, &suite, &r[0], pk_root, message, indices);
    let adrs = fors::fors_address(position.0, position.1);
    let fors_pk = fors::fors_pk_from_sig(params, &suite, fors_sig, indices, &adrs);
    Ok(tree::ht_verify(
        params, &suite, &fors_pk, ht_sig, position, pk_root,
    ))
}

#[cfg(test)]
#[path = "../tests/unit/slh/engine.rs"]
mod tests;
