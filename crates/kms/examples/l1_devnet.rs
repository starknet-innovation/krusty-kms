//! Generate signed inputs for `bash tools/check.sh l1-devnet`.
//! All keys are public BIP-39 examples. Never fund these addresses on a real network.

use krusty_kms::{
    l1_address, l1_authorize_tx, l1_public_key, L1AccountDeclaration, L1AccountDefinition,
    L1Action, L1ActionBody, L1DefinitionChange, L1Scheme, L1SignerSet, L1Transaction, L1Transfer,
};
use krusty_kms_common::Result;
use serde_json::{json, Value};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const RECIPIENT: [u8; 32] = [0x77; 32];

fn hex(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn transaction(body: L1ActionBody, scheme: L1Scheme, index: u32) -> Result<Value> {
    let digest = body.tx_hash()?;
    let authorization = l1_authorize_tx(MNEMONIC, None, scheme, index, &digest)?;
    let signed = L1Transaction {
        body,
        owner: Some(authorization),
        guardian: None,
    };
    Ok(json!({"hash": hex(digest), "transaction": hex(signed.encode()?)}))
}

fn scenario(scheme: L1Scheme) -> Result<Value> {
    let key = |index| l1_public_key(MNEMONIC, None, scheme, index).map(|k| l1_address(scheme, &k));
    let original = key(0)?;
    let rotated = key(1)?;
    let declaration = L1AccountDeclaration {
        definition: L1AccountDefinition::initial(original),
        salt: [0xa5; 32],
    };
    let sender = declaration.address();
    let action = |nonce, action| L1ActionBody {
        network: 42,
        sender,
        nonce,
        price: 2,
        priority: 1,
        signer_set: L1SignerSet::Owner,
        declaration: (nonce == 0).then(|| declaration.clone()),
        action,
    };
    let pay = |nonce| {
        action(
            nonce,
            L1Action::Transfers(vec![L1Transfer {
                recipient: RECIPIENT,
                amount: 123,
            }]),
        )
    };
    let rotate = L1Action::ChangeDefinition(L1DefinitionChange {
        key_hashes: Some(vec![rotated]),
        ..L1DefinitionChange::default()
    });
    Ok(json!({
        "scheme": scheme.name(), "sender": hex(sender), "recipient": hex(RECIPIENT),
        "original": hex(original), "rotated": hex(rotated),
        "first": transaction(pay(0), scheme, 0)?,
        "rotate": transaction(action(1, rotate), scheme, 0)?,
        "stale": transaction(pay(2), scheme, 0)?,
        "second": transaction(pay(2), scheme, 1)?,
        "alert": transaction(action(3, L1Action::Alert(1)), scheme, 1)?,
    }))
}

fn main() -> Result<()> {
    // These are the schemes supported by the pinned public node.
    for tag in 1..=3 {
        println!("{}", scenario(L1Scheme::from_tag(tag)?)?);
    }
    Ok(())
}
