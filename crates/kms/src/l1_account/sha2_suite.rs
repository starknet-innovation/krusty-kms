//! FIPS 205's SHA-2 instantiation for security category 1 (§11.2.1).
//!
//! ```text
//! F, H, T_l(PK.seed, ADRS, M) = Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || M))
//! PRF(PK.seed, SK.seed, ADRS) = Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || SK.seed))
//! PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M))
//! H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
//! ```
//!
//! `ADRSc` is the 22-byte compressed address. `PK.seed || 0^48` is one SHA-256
//! block, absorbed once per key and cloned.
//!
//! `sha2`'s `zeroize` feature wipes a hasher's state on drop; a digest that
//! is secret (a `PRF` output) is wiped here after it is copied out.

use crate::slh::address::Address;
use crate::slh::{HashSuite, MsgDigest, Node, MAX_DIGEST_LEN, N};
use crate::zeroizing_hmac::hmac;
use krusty_kms_common::Result;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const BLOCK_LEN: usize = 64;
const DIGEST_LEN: usize = 32;

pub(super) struct Sha2Suite {
    pk_seed: Node,
    /// SHA-256 after absorbing `PK.seed || 0^48`.
    seeded: Sha256,
}

impl Sha2Suite {
    /// `Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || parts...))`, wiped on drop.
    fn tweak(&self, adrs: &Address, parts: &[&[u8]]) -> Zeroizing<Node> {
        let mut hasher = self.seeded.clone();
        hasher.update(adrs.compressed_bytes());
        for part in parts {
            hasher.update(part);
        }
        let mut digest = hasher.finalize();
        let mut node = Zeroizing::new([0u8; N]);
        node.copy_from_slice(&digest[..N]);
        digest.as_mut_slice().zeroize();
        node
    }
}

impl HashSuite for Sha2Suite {
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    const PARALLEL_LEAVES: bool = true;

    fn new(pk_seed: &Node) -> Result<Self> {
        let mut block = [0u8; BLOCK_LEN];
        block[..N].copy_from_slice(pk_seed);
        Ok(Self {
            pk_seed: *pk_seed,
            seeded: Sha256::new_with_prefix(block),
        })
    }

    fn f(&self, adrs: &Address, m: &Node) -> Node {
        *self.tweak(adrs, &[m])
    }

    fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node {
        *self.tweak(adrs, &[left, right])
    }

    fn t(&self, adrs: &Address, nodes: &[Node]) -> Node {
        *self.tweak(adrs, &[nodes.as_flattened()])
    }

    fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node> {
        self.tweak(adrs, &[sk_seed])
    }

    fn prf_msg(&self, sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Result<Node> {
        let mac = hmac::<Sha256, DIGEST_LEN>(sk_prf, &[opt_rand, message])?;
        let mut node = [0u8; N];
        node.copy_from_slice(&mac[..N]);
        Ok(node)
    }

    /// MGF1-SHA-256 with a 4-byte big-endian counter.
    fn h_msg(&self, r: &Node, pk_root: &Node, message: &[u8], m: usize) -> MsgDigest {
        let mut digest = [0u8; MAX_DIGEST_LEN];
        let inner = Sha256::new()
            .chain_update(r)
            .chain_update(self.pk_seed)
            .chain_update(pk_root)
            .chain_update(message)
            .finalize();
        for (counter, chunk) in (0u32..).zip(digest[..m].chunks_mut(DIGEST_LEN)) {
            let block = Sha256::new()
                .chain_update(r)
                .chain_update(self.pk_seed)
                .chain_update(inner)
                .chain_update(counter.to_be_bytes())
                .finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        digest
    }
}
