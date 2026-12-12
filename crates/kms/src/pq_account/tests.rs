//! Post-quantum account signer checks. The vectors in
//! `tests/fixtures/pq_account_vectors.json` come from two independent
//! references (see `tools/pq-account-vectors.py`), and the Falcon fixture is
//! the account contract verifier's own standard SHAKE-256 test signature.

use super::*;
use crate::mnemonic::mnemonic_to_seed;
use serde::Deserialize;

const CAIRO_FALCON_FIXTURE: &str =
    include_str!("../../tests/fixtures/pq_account_falcon_cairo_fixture.json");

#[derive(Deserialize)]
struct FeltFixture {
    hash: String,
    public_key: Vec<String>,
    signature: Vec<String>,
}

fn felt(hex: &str) -> Felt {
    Felt::from_hex(hex).expect("fixture felt")
}

fn felts(hex: &[String]) -> Vec<Felt> {
    hex.iter().map(|value| felt(value)).collect()
}

fn test_seed(byte: u8) -> [u8; 64] {
    [byte; 64]
}

#[test]
fn scheme_ids_round_trip_and_unknown_ids_fail() {
    for scheme in [PqScheme::SlhDsaBlake2s128s, PqScheme::Falcon512] {
        assert_eq!(PqScheme::from_id(scheme.id()).unwrap(), scheme);
    }
    assert!(PqScheme::from_id(0).is_err());
    assert!(PqScheme::from_id(3).is_err());
}

#[test]
fn account_index_must_be_below_two_to_the_31() {
    let seed = test_seed(1);
    for scheme in [PqScheme::SlhDsaBlake2s128s, PqScheme::Falcon512] {
        assert!(pq_public_key_from_seed(&seed, scheme, MAX_ACCOUNT_INDEX + 1).is_err());
    }
}

#[test]
fn scheme_keys_are_domain_separated() {
    let seed = test_seed(2);
    let slh = scheme_key(&seed, PqScheme::SlhDsaBlake2s128s, 0).unwrap();
    let falcon = scheme_key(&seed, PqScheme::Falcon512, 0).unwrap();
    let next = scheme_key(&seed, PqScheme::SlhDsaBlake2s128s, 1).unwrap();
    assert_ne!(*slh, *falcon);
    assert_ne!(*slh, *next);
}

#[test]
fn slh_signature_round_trips_and_rejects_tampering() {
    let seed = test_seed(3);
    let hash = Felt::from(0x1234_5678_u64);
    let scheme = PqScheme::SlhDsaBlake2s128s;
    let key = pq_public_key_from_seed(&seed, scheme, 0).unwrap();
    let signature = sign_pq_hash_from_seed(&seed, scheme, 0, &hash).unwrap();
    assert_eq!(key.len(), SLH_PUBLIC_KEY_FELTS);
    assert_eq!(signature.len(), SLH_SIGNATURE_FELTS);
    assert!(verify_pq_hash(scheme, &key, &hash, &signature).unwrap());
    assert!(!verify_pq_hash(scheme, &key, &(hash + Felt::ONE), &signature).unwrap());
    for at in [0, 1, 200, SLH_SIGNATURE_FELTS - 1] {
        let mut tampered = signature.clone();
        tampered[at] += Felt::ONE;
        assert!(!verify_pq_hash(scheme, &key, &hash, &tampered).unwrap());
    }
    let mut oversized = signature.clone();
    oversized[5] = Felt::from(u128::MAX) + Felt::ONE;
    assert!(!verify_pq_hash(scheme, &key, &hash, &oversized).unwrap());
    assert!(!verify_pq_hash(scheme, &key, &hash, &signature[1..]).unwrap());
}

/// Every SLH-DSA key component is a fixed 16-byte array (`Node`, `SlhKey`), so a
/// wrong length can only arrive as felts; each malformed shape must be refused.
#[test]
fn slh_rejects_malformed_key_and_signature_lengths() {
    let seed = test_seed(5);
    let hash = Felt::from(77u64);
    let scheme = PqScheme::SlhDsaBlake2s128s;
    let key = pq_public_key_from_seed(&seed, scheme, 0).unwrap();
    let signature = sign_pq_hash_from_seed(&seed, scheme, 0, &hash).unwrap();
    let too_wide = Felt::from(u128::MAX) + Felt::ONE;
    let bad_keys = [
        vec![],
        key[..1].to_vec(),
        [key.clone(), vec![Felt::ZERO]].concat(),
        vec![too_wide, key[1]],
        vec![key[0], too_wide],
    ];
    for bad in &bad_keys {
        assert!(!verify_pq_hash(scheme, bad, &hash, &signature).unwrap());
    }
    let longer = [signature.clone(), vec![Felt::ZERO]].concat();
    assert!(!verify_pq_hash(scheme, &key, &hash, &longer).unwrap());
    assert!(!verify_pq_hash(scheme, &key, &hash, &[]).unwrap());
    assert!(verify_pq_hash(scheme, &key, &hash, &signature).unwrap());
}

#[test]
fn falcon_verifies_the_contract_verifiers_fixture() {
    let fixture: FeltFixture = serde_json::from_str(CAIRO_FALCON_FIXTURE).unwrap();
    let (key, hash) = (felts(&fixture.public_key), felt(&fixture.hash));
    let signature = felts(&fixture.signature);
    let scheme = PqScheme::Falcon512;
    assert!(verify_pq_hash(scheme, &key, &hash, &signature).unwrap());
    assert!(!verify_pq_hash(scheme, &key, &(hash + Felt::ONE), &signature).unwrap());
    // s1, each salt half and the hint.
    for at in [0, 28, 29, 30, 31, 59] {
        let mut tampered = signature.clone();
        tampered[at] += Felt::ONE;
        assert!(!verify_pq_hash(scheme, &key, &hash, &tampered).unwrap());
    }
}

#[cfg(feature = "pq-falcon")]
#[test]
fn falcon_signature_round_trips_deterministically() {
    let seed = test_seed(4);
    let hash = Felt::from_hex("0x7a3b").unwrap();
    let scheme = PqScheme::Falcon512;
    let key = pq_public_key_from_seed(&seed, scheme, 0).unwrap();
    let signature = sign_pq_hash_from_seed(&seed, scheme, 0, &hash).unwrap();
    assert_eq!(key.len(), FALCON_PUBLIC_KEY_FELTS);
    assert_eq!(signature.len(), FALCON_SIGNATURE_FELTS);
    assert!(verify_pq_hash(scheme, &key, &hash, &signature).unwrap());
    assert_eq!(
        sign_pq_hash_from_seed(&seed, scheme, 0, &hash).unwrap(),
        signature
    );
    let other = sign_pq_hash_from_seed(&seed, scheme, 0, &(hash + Felt::ONE)).unwrap();
    assert_ne!(
        other[29..31],
        signature[29..31],
        "a new hash draws a new salt"
    );
    let other_key = pq_public_key_from_seed(&seed, scheme, 1).unwrap();
    assert!(!verify_pq_hash(scheme, &other_key, &hash, &signature).unwrap());
}

const VECTORS: &str = include_str!("../../tests/fixtures/pq_account_vectors.json");

#[derive(Deserialize)]
struct Vectors {
    slh_dsa_blake2s_128s: Vec<Vector>,
    #[cfg_attr(not(feature = "pq-falcon-keys"), allow(dead_code))]
    falcon512: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    mnemonic: String,
    passphrase: String,
    account_index: u32,
    hash: String,
    scheme_key: String,
    public_key: Option<Vec<String>>,
    signature: Option<Vec<String>>,
}

fn check_vectors(vectors: &[Vector], scheme: PqScheme) {
    assert!(!vectors.is_empty());
    for vector in vectors {
        let passphrase = Some(vector.passphrase.as_str()).filter(|p| !p.is_empty());
        let seed = mnemonic_to_seed(&vector.mnemonic, passphrase.unwrap_or("")).unwrap();
        let k = scheme_key(&seed, scheme, vector.account_index).unwrap();
        assert_eq!(hex::encode(*k), vector.scheme_key);
        let hash = felt(&vector.hash);
        let key = pq_public_key(&vector.mnemonic, passphrase, scheme, vector.account_index);
        let signature = sign_pq_hash(
            &vector.mnemonic,
            passphrase,
            scheme,
            vector.account_index,
            &hash,
        );
        let (key, signature) = (key.unwrap(), signature.unwrap());
        assert_eq!(
            &key,
            &felts(vector.public_key.as_ref().expect("public key"))
        );
        assert_eq!(
            &signature,
            &felts(vector.signature.as_ref().expect("signature"))
        );
        assert!(verify_pq_hash(scheme, &key, &hash, &signature).unwrap());
    }
}

#[test]
fn slh_matches_the_reference_vectors() {
    let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
    check_vectors(&vectors.slh_dsa_blake2s_128s, PqScheme::SlhDsaBlake2s128s);
}

#[cfg(feature = "pq-falcon")]
#[test]
fn falcon_matches_the_recorded_vectors() {
    let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
    check_vectors(&vectors.falcon512, PqScheme::Falcon512);
}

/// Prints the Falcon-512 public keys and signatures for the fixture, which
/// `tools/pq-account-vectors.py check --falcon-py` then verifies.
#[cfg(feature = "pq-falcon")]
#[test]
#[ignore = "fixture helper: cargo test -p krusty-kms --features pq-falcon --lib print_falcon_vectors -- --ignored --nocapture"]
fn print_falcon_vectors() {
    let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
    for vector in &vectors.falcon512 {
        let passphrase = Some(vector.passphrase.as_str()).filter(|p| !p.is_empty());
        let (index, hash) = (vector.account_index, felt(&vector.hash));
        let key = pq_public_key(&vector.mnemonic, passphrase, PqScheme::Falcon512, index).unwrap();
        let signature = sign_pq_hash(
            &vector.mnemonic,
            passphrase,
            PqScheme::Falcon512,
            index,
            &hash,
        )
        .unwrap();
        let hex = |values: &[Felt]| values.iter().map(Felt::to_hex_string).collect::<Vec<_>>();
        println!(
            "{}",
            serde_json::json!({"hash": vector.hash, "public_key": hex(&key), "signature": hex(&signature)})
        );
    }
}

/// Key generation alone needs only `pq-falcon-keys`, which builds on the
/// published fn-dsa crates: every recorded public key, with no signing.
#[cfg(feature = "pq-falcon-keys")]
#[test]
fn falcon_public_keys_match_the_recorded_vectors() {
    let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
    assert!(!vectors.falcon512.is_empty());
    for vector in &vectors.falcon512 {
        let passphrase = Some(vector.passphrase.as_str()).filter(|p| !p.is_empty());
        let key = pq_public_key(
            &vector.mnemonic,
            passphrase,
            PqScheme::Falcon512,
            vector.account_index,
        )
        .unwrap();
        assert_eq!(
            &key,
            &felts(vector.public_key.as_ref().expect("public key"))
        );
    }
}

#[cfg(not(feature = "pq-falcon-keys"))]
#[test]
fn falcon_keys_and_signing_need_the_feature() {
    let seed = test_seed(6);
    let scheme = PqScheme::Falcon512;
    assert!(pq_public_key_from_seed(&seed, scheme, 0).is_err());
    assert!(sign_pq_hash_from_seed(&seed, scheme, 0, &Felt::ONE).is_err());
}

#[cfg(all(feature = "pq-falcon-keys", not(feature = "pq-falcon")))]
#[test]
fn falcon_signing_needs_the_signing_feature() {
    let seed = test_seed(6);
    let scheme = PqScheme::Falcon512;
    assert_eq!(
        pq_public_key_from_seed(&seed, scheme, 0).unwrap().len(),
        FALCON_PUBLIC_KEY_FELTS
    );
    assert!(sign_pq_hash_from_seed(&seed, scheme, 0, &Felt::ONE).is_err());
}
