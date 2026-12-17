use krusty_kms::{l1_address, l1_authorize_tx, l1_public_key, l1_verify_tx, L1Scheme};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wallet {
    mnemonic: String,
    passphrase: String,
    account_index: u32,
    tag: u8,
    tx_hash: String,
    public_key: String,
    address: String,
    authorization_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Derivation {
    mnemonic: String,
    passphrase: String,
    account_index: u32,
    tag: u8,
    public_key: String,
    address: String,
}

#[test]
fn every_published_wallet_derivation_matches() {
    let rows: [Derivation; 16] =
        serde_json::from_str(include_str!("../fixtures/l1_derivation_vectors.json")).unwrap();
    let mut covered = std::collections::BTreeSet::new();
    for row in rows {
        let scheme = L1Scheme::from_tag(row.tag).unwrap();
        let pass = Some(row.passphrase.as_str());
        let key = l1_public_key(&row.mnemonic, pass, scheme, row.account_index).unwrap();
        assert_eq!(hex::encode(key), row.public_key);
        assert_eq!(hex::encode(l1_address(scheme, &key)), row.address);
        covered.insert((row.tag, row.account_index, row.passphrase));
    }
    for tag in 1..=4 {
        for (index, pass) in [(0, ""), (1, ""), (0, "TREZOR"), (0x7fff_ffff, "")] {
            assert!(covered.contains(&(tag, index, pass.to_string())));
        }
    }
}

#[test]
fn wallets_match_public_node_and_openssl() {
    let data = include_str!("../fixtures/l1_wallet_vectors.json");
    let wallets: [Wallet; 4] = serde_json::from_str(data).unwrap();
    for (tag, wallet) in (1..=4).zip(wallets) {
        assert_eq!(wallet.tag, tag);
        let scheme = L1Scheme::from_tag(tag).unwrap();
        let phrase = &wallet.mnemonic;
        let pass = Some(wallet.passphrase.as_str());
        let index = wallet.account_index;
        let hash = hex::decode(wallet.tx_hash).unwrap().try_into().unwrap();
        let key = l1_public_key(phrase, pass, scheme, index).unwrap();
        assert_eq!(hex::encode(key), wallet.public_key);
        assert_eq!(hex::encode(l1_address(scheme, &key)), wallet.address);
        let auth = l1_authorize_tx(phrase, pass, scheme, index, &hash).unwrap();
        assert_eq!(auth[0], tag);
        assert_eq!(auth[1..33], key);
        assert_eq!(
            hex::encode(Sha256::digest(&auth)),
            wallet.authorization_sha256
        );
        assert!(l1_verify_tx(&auth, &hash).unwrap());
    }
}

/// Scheduling cannot affect either the key or any signature byte. The
/// no-default-features build checks the serial path against these same wallets.
#[cfg(all(feature = "parallel", not(target_family = "wasm")))]
#[test]
fn signing_is_independent_of_the_worker_count() {
    let wallets: [Wallet; 4] =
        serde_json::from_str(include_str!("../fixtures/l1_wallet_vectors.json")).unwrap();
    let sign = || {
        wallets.each_ref().map(|wallet| {
            let scheme = L1Scheme::from_tag(wallet.tag).unwrap();
            let hash = hex::decode(&wallet.tx_hash).unwrap().try_into().unwrap();
            l1_authorize_tx(
                &wallet.mnemonic,
                Some(&wallet.passphrase),
                scheme,
                wallet.account_index,
                &hash,
            )
            .unwrap()
        })
    };
    let run = |threads| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(sign)
    };
    let one = run(1);
    let several = run(4);
    for (wallet, (a, b)) in wallets.iter().zip(one.iter().zip(several.iter())) {
        assert!(a == b, "different authorization at tag {}", wallet.tag);
        assert_eq!(hex::encode(Sha256::digest(a)), wallet.authorization_sha256);
    }
}
