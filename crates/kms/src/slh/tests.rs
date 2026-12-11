//! Engine tests, on a hash suite of their own.

use super::*;
use sha2::{Digest, Sha256};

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

/// A suite of this module's own, so that the engine's tests need no
/// caller's hash functions: SHA-256 over a label, `PK.seed`, the full
/// address and the inputs. It is no standard's instantiation, and no model
/// for one: `PRF`'s output passes through a plain array here.
struct TestSuite(Node);

impl TestSuite {
    fn hash(&self, label: u8, parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([label]);
        hasher.update(self.0);
        parts.iter().for_each(|part| hasher.update(part));
        hasher.finalize().into()
    }

    fn node(&self, label: u8, adrs: &Address, parts: &[&[u8]]) -> Zeroizing<Node> {
        let adrs = adrs.fips_bytes();
        let digest = self.hash(label, &[&[adrs.as_slice()], parts].concat());
        let mut node = Zeroizing::new([0u8; N]);
        node.copy_from_slice(&digest[..N]);
        node
    }
}

impl HashSuite for TestSuite {
    fn new(pk_seed: &Node) -> Result<Self> {
        Ok(Self(*pk_seed))
    }

    fn f(&self, adrs: &Address, m: &Node) -> Node {
        *self.node(0, adrs, &[m])
    }

    fn h(&self, adrs: &Address, left: &Node, right: &Node) -> Node {
        *self.node(1, adrs, &[left, right])
    }

    fn t(&self, adrs: &Address, nodes: &[Node]) -> Node {
        *self.node(2, adrs, &[nodes.as_flattened()])
    }

    fn prf(&self, adrs: &Address, sk_seed: &Node) -> Zeroizing<Node> {
        self.node(3, adrs, &[sk_seed])
    }

    fn prf_msg(&self, sk_prf: &Node, opt_rand: &Node, message: &[u8]) -> Result<Node> {
        Ok(*self.node(4, &Address::default(), &[sk_prf, opt_rand, message]))
    }

    fn h_msg(&self, r: &Node, pk_root: &Node, message: &[u8]) -> MsgDigest {
        let mut digest = [0u8; MAX_DIGEST_LEN];
        digest.copy_from_slice(&self.hash(5, &[r, pk_root, message])[..MAX_DIGEST_LEN]);
        digest
    }
}

/// The engine end to end on its own suite. It shows that signing and
/// verifying agree and that a changed signature is refused, not that the
/// output is any standard's: known answers come with each caller's suite.
#[test]
fn a_key_signs_and_its_signature_verifies() {
    let params = &Params::S128;
    let key = SecretKey::<TestSuite>::from_seed(params, &[7u8; SEED_LEN]).unwrap();
    let signature = key.sign(b"message").unwrap();
    assert_eq!(signature.len(), params.signature_nodes());
    let verify = |message: &[u8], signature: &[Node]| {
        let (seed, root) = (key.pk_seed(), key.pk_root());
        verify_internal::<TestSuite>(params, seed, root, message, signature).unwrap()
    };
    assert!(verify(b"message", &signature));
    assert!(!verify(b"massage", &signature));
    assert!(!verify(b"message", &signature[1..]));
    assert!(!verify(b"message", &[]));
    // R, the first and last FORS nodes, the first and last hypertree nodes.
    let fors_end = params.fors_sig_nodes();
    for at in [0, 1, fors_end, fors_end + 1, signature.len() - 1] {
        let mut tampered = signature.clone();
        tampered[at][0] ^= 1;
        assert!(!verify(b"message", &tampered), "node {at}");
    }
}
