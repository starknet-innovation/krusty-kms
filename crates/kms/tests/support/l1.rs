use krusty_kms::l1_devnet::{
    AccountDefinition, Action, ActionBody, DefinitionChange, NetworkRules, SignerSet, Transaction,
};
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
    pub guardian_tag: u8,
}

pub fn vectors() -> [Vector; 11] {
    serde_json::from_str(include_str!("../fixtures/l1_devnet_vectors.json")).unwrap()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionVector {
    pub name: String,
    pub request: serde_json::Value,
    pub encoded: String,
}

pub fn definitions() -> [DefinitionVector; 2] {
    serde_json::from_str(include_str!("../fixtures/l1_definition_vectors.json")).unwrap()
}

pub fn body(name: &str) -> ActionBody {
    let vector = vectors().into_iter().find(|v| v.name == name).unwrap();
    ActionBody::decode(&hex::decode(vector.body).unwrap()).unwrap()
}

pub fn signed(body: ActionBody) -> Transaction {
    signed_with_guardian(body, SCHEME)
}

pub fn signed_with_guardian(body: ActionBody, guardian: L1Scheme) -> Transaction {
    let hash = body.tx_hash().unwrap();
    let sign = |scheme, index| l1_authorize_tx(MNEMONIC, None, scheme, index, &hash).unwrap();
    Transaction {
        owner: (body.signer_set != SignerSet::Guardian).then(|| sign(SCHEME, 0)),
        guardian: (body.signer_set != SignerSet::Owner).then(|| sign(guardian, 1)),
        body,
    }
}

pub fn rules() -> NetworkRules {
    NetworkRules {
        network: body("transfer").network,
        schemes: vec![SCHEME],
        min_transfer_seconds: 180,
        max_transfer_seconds: 200,
        max_owner_seconds: 300,
        max_recovery_seconds: 3600,
        max_config_change_tip: 2,
        max_alert_tip: 2,
        alert_steps: 3,
        watchtowers: (10..=17).map(|v| [v; 32]).collect(),
    }
}

pub fn guarded() -> AccountDefinition {
    let [_, maximal] = definitions();
    assert_eq!(maximal.name, "maximal");
    AccountDefinition::decode(&hex::decode(maximal.encoded).unwrap()).unwrap()
}

pub fn change(name: &str) -> DefinitionChange {
    let Action::ChangeDefinition(change) = body(name).action else {
        panic!()
    };
    change
}
