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
