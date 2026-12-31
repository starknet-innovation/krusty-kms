//! Starknet L1 key derivation checks: the SLIP-0021 paths of an account, and
//! the vectors of the network's wallet convention.

use super::*;
use serde::Deserialize;

/// The convention's own vectors, copied from the reference (see
/// `tests/fixtures/README.md`).
const VECTORS: &str = include_str!("../../tests/fixtures/l1_wallet_key_derivation_vectors.json");
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SCHEMES: [L1Scheme; 4] = L1Scheme::ALL;

/// One account of the vectors. Byte strings are `0x` and lowercase hex.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    mnemonic: String,
    passphrase: String,
    bip39_seed: String,
    scheme: String,
    account_index: u32,
    slip21_path: [String; 3],
    slip21_leaf_keys: LeafKeys,
    keygen_seed: String,
    public_key: String,
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafKeys {
    #[serde(rename = "SK.seed")]
    sk_seed: String,
    #[serde(rename = "SK.prf")]
    sk_prf: String,
    #[serde(rename = "PK.seed")]
    pk_seed: String,
}

fn text(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Every step of every vector of the convention, from the mnemonic to the
/// address. The derivation is a compatibility contract: these must not move.
#[test]
fn every_vector_of_the_wallet_convention_is_reproduced() {
    let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
    let accounts: Vec<_> = vectors
        .iter()
        .map(|v| (v.scheme.as_str(), v.passphrase.as_str(), v.account_index))
        .collect();
    let expected: Vec<_> = SCHEMES
        .into_iter()
        .flat_map(|scheme| {
            [("", 0), ("", 1), ("TREZOR", 0), ("", MAX_ACCOUNT_INDEX)]
                .map(|(passphrase, index)| (scheme.name(), passphrase, index))
        })
        .collect();
    assert_eq!(accounts, expected);

    let schemes = SCHEMES.into_iter().flat_map(|scheme| [scheme; 4]);
    for (position, (vector, scheme)) in vectors.iter().zip(schemes).enumerate() {
        let index = vector.account_index;
        let case = format!("vector {position}");
        assert_eq!(vector.mnemonic, MNEMONIC, "{case}");
        let seed = mnemonic_to_seed(MNEMONIC, &vector.passphrase).unwrap();
        assert_eq!(text(seed.as_ref()), vector.bip39_seed, "{case}");

        // The path as the vector writes it, walked label by label.
        let LeafKeys {
            sk_seed,
            sk_prf,
            pk_seed,
        } = &vector.slip21_leaf_keys;
        let leaves = [
            ("SK.seed", sk_seed),
            ("SK.prf", sk_prf),
            ("PK.seed", pk_seed),
        ];
        for (label, leaf_key) in leaves {
            let [context, decimal, scheme_label] = &vector.slip21_path;
            assert_eq!(scheme_label, scheme.derivation_label(), "{case}");
            let path = [context, decimal, scheme_label, label].map(str::as_bytes);
            assert_eq!(text(&*slip21_key(seed.as_ref(), &path).unwrap()), *leaf_key);
            let derived = input_leaf_key(seed.as_ref(), scheme, index, label.as_bytes()).unwrap();
            assert_eq!(text(&*derived), *leaf_key, "{case} {label}");
        }

        let inputs = keygen_seed(seed.as_ref(), scheme, index).unwrap();
        assert_eq!(text(&*inputs), vector.keygen_seed, "{case}");
        let passphrase = Some(vector.passphrase.as_str()).filter(|text| !text.is_empty());
        let public_key = l1_public_key(MNEMONIC, passphrase, scheme, index).unwrap();
        assert_eq!(text(&public_key), vector.public_key, "{case}");
        assert_eq!(text(&l1_address(scheme, &public_key)), vector.address);
    }
    assert!(l1_public_key("not a mnemonic", None, SCHEMES[0], 0).is_err());
}

/// SLIP-0021's published example, which has a path of two labels.
#[test]
fn a_path_of_labels_matches_the_slip_0021_example() {
    let seed = mnemonic_to_seed(&["all"; 12].join(" "), "").unwrap();
    let key = |labels: &[&[u8]]| hex::encode(*slip21_key(seed.as_ref(), labels).unwrap());
    assert_eq!(
        key(&[b"SLIP-0021", b"Master encryption key"]),
        "ea163130e35bbafdf5ddee97a17b39cef2be4b4f390180d65b54cf05c6a82fde"
    );
    assert_eq!(
        key(&[b"SLIP-0021", b"Authentication key"]),
        "47194e938ab24cc82bfa25f6486ed54bebe79c40ae2a5a32ea6db294d81861a6"
    );
}

/// The one label 4.3.0 derived an account from no longer gives its keys.
#[test]
fn the_keys_of_4_3_0_are_not_derived() {
    // Krusty 4.3.0's account 0 of the test mnemonic, under each scheme.
    let earlier = [
        "5f77d9d5d013102856bb7131da77badd4b9f20ce431cd7a24d511a8ce2d50992",
        "357e031ee63d3ca3e2fbf60a807888322da284441920e6dd26925223d8d01066",
        "fc0a2a12c3e4c34c59204b71457712ea8bf100cc34f7f268220a8ac5d5be4601",
        "c1c26bb696519cfb30e1556c1a7012629455ebd4fa24a16e41d689443c65bcb8",
    ];
    for (scheme, earlier) in SCHEMES.into_iter().zip(earlier) {
        let derived = l1_public_key(MNEMONIC, None, scheme, 0).unwrap();
        assert_ne!(hex::encode(derived), earlier, "{scheme:?}");
    }
}
