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
//! Only the public prefix state is reused. The `sha2` core, input buffer
//! and digest of each tweak wipe on drop, including during unwinding.

use crate::slh::address::Address;
use crate::slh::{HashSuite, MsgDigest, Node, MAX_DIGEST_LEN, N};
use crate::zeroizing_hmac::hmac;
use krusty_kms_common::{KmsError, Result};
use sha2::block_api::Sha256VarCore;
use sha2::digest::block_api::{Buffer, UpdateCore, VariableOutputCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const BLOCK_LEN: usize = 64;
const DIGEST_LEN: usize = 32;

pub(super) struct Sha2Suite {
    pk_seed: Node,
    /// SHA-256 after absorbing `PK.seed || 0^48`.
    seeded: Sha256VarCore,
}

impl Sha2Suite {
    /// `Trunc_n(SHA-256(PK.seed || 0^48 || ADRSc || parts...))`, wiped on drop.
    #[inline]
    fn tweak<const K: usize>(&self, adrs: &Address, parts: [&[u8]; K]) -> Zeroizing<Node> {
        let mut core = self.seeded.clone();
        let mut buffer = Buffer::<Sha256VarCore>::new(&adrs.compressed_bytes());
        for part in parts {
            buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
        }
        let digest = crate::slh::finish_256(&mut core, &mut buffer);
        let mut node = Zeroizing::new([0u8; N]);
        node.copy_from_slice(&digest[..N]);
        node
    }
}

impl HashSuite for Sha2Suite {
    #[cfg(all(feature = "parallel", not(target_family = "wasm")))]
    const PARALLEL_TREES: bool = true;

    fn new(pk_seed: &Node) -> Result<Self> {
        let mut block = [0u8; BLOCK_LEN];
        block[..N].copy_from_slice(pk_seed);
        let mut seeded = Sha256VarCore::new(DIGEST_LEN)
            .map_err(|_| KmsError::CryptoError("SHA-256 output size".into()))?;
        seeded.update_blocks(&[block.into()]);
        Ok(Self {
            pk_seed: *pk_seed,
            seeded,
        })
    }

    fn f(&self, adrs: &Address, m: &Node) -> Node {
        *self.tweak(adrs, [m])
    }

    fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node {
        *self.tweak(adrs, [left, right])
    }

    fn t(&self, adrs: &Address, nodes: &[Node]) -> Node {
        *self.tweak(adrs, [nodes.as_flattened()])
    }

    fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node> {
        self.tweak(adrs, [sk_seed])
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

#[cfg(test)]
#[path = "../../tests/unit/l1_account/sha2.rs"]
mod tests;
