use krusty_kms::l1_transaction::{L1ActionBody, L1SignerSet, L1Transaction};
use krusty_kms::{l1_authorize_tx, L1Scheme};
use serde::Deserialize;

pub const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub const SCHEME: L1Scheme = L1Scheme::SlhBlake2s128f;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    pub name: String,
    pub body: String,
    pub hash: String,
    pub signed_sha256: String,
    pub definition: Option<String>,
    pub address: Option<String>,
}

pub fn vectors() -> [Vector; 11] {
    serde_json::from_str(include_str!("../fixtures/l1_transaction_vectors.json")).unwrap()
}

pub fn body(name: &str) -> L1ActionBody {
    let vector = vectors().into_iter().find(|v| v.name == name).unwrap();
    L1ActionBody::decode(&hex::decode(vector.body).unwrap()).unwrap()
}

pub fn signed(body: L1ActionBody) -> L1Transaction {
    let hash = body.tx_hash().unwrap();
    let sign = |index| l1_authorize_tx(MNEMONIC, None, SCHEME, index, &hash).unwrap();
    L1Transaction {
        owner: (body.signer_set != L1SignerSet::Guardian).then(|| sign(0)),
        guardian: (body.signer_set != L1SignerSet::Owner).then(|| sign(1)),
        body,
    }
}
