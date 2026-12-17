//! Starknet L1's BLAKE2s instantiation of SLH-DSA's hash functions.
//!
//! It follows FIPS 205's SHAKE instantiation (§11.1), every function hashing
//! its inputs concatenated, with the changes the network makes so a circuit
//! can verify a signature cheaply:
//!
//! ```text
//! H(tag, data)  = BLAKE2s-256(u32le(8) || tag || data)        tag is 8 bytes
//! F, H, T_l     = Trunc_n(H(tag, PK.seed || ADRS || M))       ADRS is 20 bytes
//! PRF           = Trunc_n(H("SLH-P/v0", PK.seed || ADRS || SK.seed))
//! PRF_msg       = Trunc_n(H("SLH-R/v0", SK.prf || opt_rand || M))
//! D             = H("SLH-D/v0", R || PK.seed || PK.root || M)
//! H_msg         = Trunc_m(D)                                  m <= 32 (128s)
//!               = Trunc_m(B(0) || B(1) || ...)                m > 32  (128f)
//! B(i)          = H("SLH-M/v0", R || PK.seed || D || u32be(i))
//! ```
//!
//! The 12 bytes of framing keep every input on a 32-bit word, and `F` and
//! `PRF` hash exactly one 64-byte block.
//!
//! `H_msg` for the 128s parameters (m = 30) is one digest, cut. The 128f
//! parameters read m = 34 bytes, more than a digest holds, so there the
//! digest seeds MGF1 in the shape of FIPS 205's SHA-2 `H_msg` (§11.2.1), under
//! a tag of its own. The two are different bytes, not one a prefix of the
//! other.
//!
//! This is not the BLAKE2s suite of `pq_account`: the framing, the address
//! and `PRF_msg` all differ, and neither verifies the other's signatures.
//!
//! Every hash runs on a core and buffer that wipe on drop, secret input or
//! not. `F`, `H` and `T_l` then hand their result to the engine as a plain
//! value. Some of those are not public: the links of a WOTS+ chain below the
//! signed digit would let their holder forge under that one-time key. The
//! engine wipes the chain accumulator. Compiler copies and spills may remain.

use crate::slh::address::Address;
use crate::slh::blake2s::{blake2s_from, new_core, DIGEST_LEN};
use crate::slh::{HashSuite, MsgDigest, Node, MAX_DIGEST_LEN, N};
use blake2::Blake2sVarCore;
use krusty_kms_common::Result;
use zeroize::Zeroizing;

type Tag = &'static [u8; 8];

const F_TAG: Tag = b"SLH-F/v0";
const H_TAG: Tag = b"SLH-H/v0";
const T_TAG: Tag = b"SLH-T/v0";
const PRF_TAG: Tag = b"SLH-P/v0";
const PRF_MSG_TAG: Tag = b"SLH-R/v0";
const H_MSG_TAG: Tag = b"SLH-D/v0";
const H_MSG_MGF1_TAG: Tag = b"SLH-M/v0";

/// The length of a tag as the network's hash frames it.
const TAG_LEN: [u8; 4] = 8u32.to_le_bytes();

pub(super) struct L1Blake2s {
    pk_seed: Node,
    /// A fresh BLAKE2s-256 core, cloned per hash.
    core: Blake2sVarCore,
}

impl L1Blake2s {
    /// `H(tag, parts...)`.
    #[inline]
    fn hash<'a>(
        &self,
        tag: Tag,
        parts: impl IntoIterator<Item = &'a [u8]>,
    ) -> Zeroizing<[u8; DIGEST_LEN]> {
        let frame = [TAG_LEN.as_slice(), tag.as_slice()];
        blake2s_from(self.core.clone(), frame.into_iter().chain(parts))
    }

    /// Assemble just the public prefix, so F and PRF each fill one 64-byte
    /// block. Keep the potentially secret suffix borrowed and wipe the digest.
    #[inline]
    fn tweak<const K: usize>(
        &self,
        tag: Tag,
        adrs: &Address,
        parts: [&[u8]; K],
    ) -> Zeroizing<Node> {
        let mut prefix = [0; 4 + 8 + N + 20];
        prefix[..4].copy_from_slice(&TAG_LEN);
        prefix[4..12].copy_from_slice(tag);
        prefix[12..28].copy_from_slice(&self.pk_seed);
        prefix[28..].copy_from_slice(&adrs.l1_bytes());
        let input = std::iter::once(prefix.as_slice()).chain(parts);
        truncate(&blake2s_from(self.core.clone(), input))
    }
}

impl HashSuite for L1Blake2s {
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    const PARALLEL_TREES: bool = true;

    fn new(pk_seed: &Node) -> Result<Self> {
        Ok(Self {
            pk_seed: *pk_seed,
            core: new_core()?,
        })
    }

    fn f(&self, adrs: &Address, m: &Node) -> Node {
        *self.tweak(F_TAG, adrs, [m])
    }

    fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node {
        *self.tweak(H_TAG, adrs, [left, right])
    }

    fn t(&self, adrs: &Address, nodes: &[Node]) -> Node {
        *self.tweak(T_TAG, adrs, [nodes.as_flattened()])
    }

    fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node> {
        self.tweak(PRF_TAG, adrs, [sk_seed])
    }

    fn prf_msg(&self, sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Result<Node> {
        Ok(*truncate(
            &self.hash(PRF_MSG_TAG, [sk_prf.as_slice(), opt_rand, message]),
        ))
    }

    fn h_msg(&self, r: &Node, pk_root: &Node, message: &[u8], m: usize) -> MsgDigest {
        let hash = self.hash(H_MSG_TAG, [r.as_slice(), &self.pk_seed, pk_root, message]);
        let mut digest = [0u8; MAX_DIGEST_LEN];
        if m <= DIGEST_LEN {
            digest[..m].copy_from_slice(&hash[..m]);
            return digest;
        }
        for (counter, chunk) in (0u32..).zip(digest[..m].chunks_mut(DIGEST_LEN)) {
            let counter = counter.to_be_bytes();
            let block = self.hash(
                H_MSG_MGF1_TAG,
                [r.as_slice(), &self.pk_seed, hash.as_slice(), &counter],
            );
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        digest
    }
}

fn truncate(digest: &[u8; DIGEST_LEN]) -> Zeroizing<Node> {
    let mut node = Zeroizing::new([0u8; N]);
    node.copy_from_slice(&digest[..N]);
    node
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slh::address::AddressType;
    use blake2::{Blake2s256, Digest};

    const PK_SEED: Node = [0x11; N];

    fn address() -> (Address, [u8; 20]) {
        let mut adrs = Address::default();
        adrs.set_layer(2);
        adrs.set_tree(0x0102_0304_0506_0708);
        adrs.set_type_and_clear(AddressType::WotsPk);
        adrs.set_key_pair(0x1ff);
        adrs.set_chain(0x22);
        adrs.set_hash(9);
        let bytes = [
            2, 0, 1, 0, 8, 7, 6, 5, 4, 3, 2, 1, 0xff, 1, 0x22, 0, 9, 0, 0, 0,
        ];
        (adrs, bytes)
    }

    fn one_shot(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Blake2s256::new();
        parts.iter().for_each(|part| hasher.update(part));
        hasher.finalize().into()
    }

    /// Each function against its preimage written out, so a failure names the
    /// function instead of a signature hash.
    #[test]
    fn each_function_hashes_its_framed_preimage() {
        let suite = L1Blake2s::new(&PK_SEED).unwrap();
        let (adrs, adrs_bytes) = address();
        let (a, b) = ([0x22; N], [0x33; N]);
        let frame = |tag: &'static [u8; 8]| [&[8u8, 0, 0, 0][..], tag].concat();

        let tweak = |tag, rest: &[u8]| one_shot(&[&frame(tag), &PK_SEED, &adrs_bytes, rest]);
        assert_eq!(suite.f(&adrs, &a), tweak(b"SLH-F/v0", &a)[..N]);
        assert_eq!(
            suite.h(&adrs, &a, &b),
            tweak(b"SLH-H/v0", &[a, b].concat())[..N]
        );
        assert_eq!(
            suite.t(&adrs, &[a, b, a]),
            tweak(b"SLH-T/v0", &[a, b, a].concat())[..N]
        );
        assert_eq!(*suite.prf(&adrs, &a), tweak(b"SLH-P/v0", &a)[..N]);

        let r = one_shot(&[&frame(b"SLH-R/v0"), &a, &b, b"message"]);
        assert_eq!(suite.prf_msg(&a, &b, b"message").unwrap(), r[..N]);

        let d = one_shot(&[&frame(b"SLH-D/v0"), &a, &PK_SEED, &b, b"message"]);
        let digest = suite.h_msg(&a, &b, b"message", 30);
        assert_eq!(digest[..30], d[..30]);
        assert_eq!(digest[30..], [0; 4]);

        // Past one digest, MGF1 over `R || PK.seed || D`: all of block 0,
        // then the start of block 1.
        let block = |counter: u32| {
            let counter = counter.to_be_bytes();
            one_shot(&[&frame(b"SLH-M/v0"), &a, &PK_SEED, &d, &counter])
        };
        let digest = suite.h_msg(&a, &b, b"message", 34);
        assert_eq!(digest[..32], block(0));
        assert_eq!(digest[32..], block(1)[..2]);
        assert_ne!(digest[..30], d[..30]);
    }
}
