//! SLH-DSA-SHA2-128s and SLH-DSA-SHA2-128f against NIST's ACVP sample
//! vectors, a source that shares nothing with the network's reference crate.
//! The fixtures are `tests/fixtures/slh_dsa_sha2_128{s,f}_acvp_vectors.json`,
//! which `tools/l1-acvp-vectors.py` extracts from NIST's files; each `_source`
//! names their commit. The cases use FIPS 205's internal interface, which is
//! what the engine implements: the message is signed as given, with no
//! context.

use super::*;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// Each FIPS 205 scheme with its fixture.
const SETS: [(L1Scheme, &str); 2] = [
    (
        L1Scheme::SlhDsaSha2_128s,
        include_str!("../../fixtures/slh_dsa_sha2_128s_acvp_vectors.json"),
    ),
    (
        L1Scheme::SlhDsaSha2_128f,
        include_str!("../../fixtures/slh_dsa_sha2_128f_acvp_vectors.json"),
    ),
];

#[derive(Deserialize)]
struct Source {
    parameter_set: String,
}

#[derive(Deserialize)]
struct Vectors {
    #[serde(rename = "_source")]
    source: Source,
    key_gen: Vec<KeyGen>,
    sig_gen: Vec<SigGen>,
    sig_ver: Vec<SigVer>,
}

#[derive(Deserialize)]
struct KeyGen {
    tc_id: u32,
    seed: String,
    public_key: String,
}

#[derive(Deserialize)]
struct SigGen {
    tc_id: u32,
    seed: String,
    public_key: String,
    message: String,
    signature_sha256: String,
}

#[derive(Deserialize)]
struct SigVer {
    tc_id: u32,
    reason: String,
    valid: bool,
    public_key: String,
    message: String,
    signature: String,
}

/// Each scheme with its vectors, which must be the ones of its own set.
fn sets() -> impl Iterator<Item = (L1Scheme, Vectors)> {
    SETS.into_iter().map(|(scheme, fixture)| {
        let vectors: Vectors = serde_json::from_str(fixture).unwrap();
        assert_eq!(vectors.source.parameter_set, scheme.name());
        (scheme, vectors)
    })
}

fn bytes<const L: usize>(hex_text: &str) -> [u8; L] {
    hex::decode(hex_text)
        .expect("fixture hex")
        .try_into()
        .expect("fixture length")
}

#[test]
fn key_generation_matches_acvp() {
    for (scheme, vectors) in sets() {
        assert_eq!(vectors.key_gen.len(), 10);
        for case in vectors.key_gen {
            let key = scheme.keygen(&bytes(&case.seed)).unwrap();
            assert_eq!(
                hex::encode(key.public_key()),
                case.public_key,
                "tcId {}",
                case.tc_id
            );
        }
    }
}

#[test]
fn deterministic_signatures_match_acvp() {
    for (scheme, vectors) in sets() {
        assert_eq!(vectors.sig_gen.len(), 7);
        for case in vectors.sig_gen {
            let key = scheme.keygen(&bytes(&case.seed)).unwrap();
            assert_eq!(hex::encode(key.public_key()), case.public_key);
            let message = hex::decode(&case.message).unwrap();
            let authorization = key.sign(&message).unwrap();
            let signature = &authorization[1 + super::L1_PUBLIC_KEY_BYTES..];
            assert_eq!(
                hex::encode(Sha256::digest(signature)),
                case.signature_sha256,
                "tcId {}",
                case.tc_id
            );
        }
    }
}

/// One case per outcome NIST lists: a valid signature, a changed message, a
/// change in each part of the signature, and a signature one byte short or
/// long. A signature that is not a whole number of nodes is refused here on
/// its length, as in `l1_verify_tx`, so the engine judges five of the seven;
/// of the short one it is also given the whole nodes, and must refuse them.
#[test]
fn verification_verdicts_match_acvp() {
    for (scheme, vectors) in sets() {
        let cases = vectors.sig_ver;
        assert_eq!(cases.len(), 7);
        assert_eq!(cases.iter().filter(|case| case.valid).count(), 1);
        for case in cases {
            let message = hex::decode(&case.message).unwrap();
            let signature = hex::decode(&case.signature).unwrap();
            let (nodes, rest) = signature.as_chunks::<N>();
            let verified = rest.is_empty()
                && scheme
                    .verify(&bytes(&case.public_key), &message, nodes)
                    .unwrap();
            assert_eq!(verified, case.valid, "tcId {}: {}", case.tc_id, case.reason);
            if nodes.len() * N < scheme.signature_bytes() {
                let public_key = bytes(&case.public_key);
                assert!(!scheme.verify(&public_key, &message, nodes).unwrap());
            }
        }
    }
}
