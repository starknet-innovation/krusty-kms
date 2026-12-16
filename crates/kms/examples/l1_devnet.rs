//! Generate signed inputs for `bash tools/check.sh l1-devnet`.
//! All keys are public BIP-39 examples. Never fund these addresses on a real network.

use krusty_kms::{
    l1_address, l1_authorize_tx, l1_public_key, L1AccountDeclaration, L1AccountDefinition,
    L1Action, L1ActionBody, L1DefinitionChange, L1GuardianChange, L1RecoveryDelay, L1Scheme,
    L1SignerSet, L1Transaction, L1Transfer,
};
use krusty_kms_common::Result as KmsResult;
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::process::Command;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const RECIPIENT: [u8; 32] = [0x77; 32];

fn hex(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn transaction(
    body: L1ActionBody,
    scheme: L1Scheme,
    owner: Option<u32>,
    guardian: Option<u32>,
) -> KmsResult<Value> {
    let digest = body.tx_hash()?;
    let sign = |index| l1_authorize_tx(MNEMONIC, None, scheme, index, &digest);
    let signed = L1Transaction {
        body,
        owner: owner.map(sign).transpose()?,
        guardian: guardian.map(sign).transpose()?,
    };
    Ok(json!({"hash": hex(digest), "transaction": hex(signed.encode()?)}))
}

fn body(sender: [u8; 32], nonce: u64, action: L1Action) -> L1ActionBody {
    L1ActionBody {
        network: 42,
        sender,
        nonce,
        price: 2,
        priority: 1,
        signer_set: L1SignerSet::Owner,
        declaration: None,
        action,
    }
}

fn payment(amount: u128) -> L1Transfer {
    L1Transfer {
        recipient: RECIPIENT,
        amount,
    }
}

fn rotate(key: [u8; 32]) -> L1Action {
    L1Action::ChangeDefinition(L1DefinitionChange {
        key_hashes: Some(vec![key]),
        ..L1DefinitionChange::default()
    })
}

fn protect(guardian: [u8; 32]) -> L1Action {
    L1Action::ChangeDefinition(L1DefinitionChange {
        guardian: L1GuardianChange::Set(guardian),
        transfer_delay_seconds: Some(180),
        owner_delay_seconds: Some(180),
        recovery_delay: Some(L1RecoveryDelay::After(180)),
        ..L1DefinitionChange::default()
    })
}

// The reference's public genesis key installs our test key. Verify the
// resulting transaction in Krusty before using its sender for the alerts.
fn watchtower(
    program: &OsStr,
    scheme: L1Scheme,
    key: [u8; 32],
) -> Result<Value, Box<dyn std::error::Error>> {
    let output = Command::new(program)
        .arg(scheme.name())
        .arg(serde_json::to_string(&key)?)
        .output()?;
    if !output.status.success() {
        return Err("public watchtower setup failed".into());
    }
    let tx = L1Transaction::decode(&output.stdout)?;
    let address = tx.body.sender;
    assert_eq!(tx.body, body(address, 0, rotate(key)));
    let alert = |nonce, level| {
        transaction(
            body(address, nonce, L1Action::Alert(level)),
            scheme,
            Some(0),
            None,
        )
    };
    Ok(json!({
        "address": hex(address),
        "setup": {"hash": hex(tx.body.tx_hash()?), "transaction": hex(output.stdout)},
        "low": alert(1, 1)?,
        "repeat": alert(2, 1)?,
        "high": alert(2, 3)?,
    }))
}

fn scenario(scheme: L1Scheme, setup: &OsStr) -> Result<Value, Box<dyn std::error::Error>> {
    let key = |index| l1_public_key(MNEMONIC, None, scheme, index).map(|k| l1_address(scheme, &k));
    let (original, rotated, guardian) = (key(0)?, key(1)?, key(2)?);
    let declaration = L1AccountDeclaration {
        definition: L1AccountDefinition::initial(original),
        salt: [0xa5; 32],
    };
    let sender = declaration.address();
    let fund = L1Transfer {
        recipient: guardian,
        amount: 250_000,
    };
    let mut first = body(sender, 0, L1Action::Transfers(vec![payment(123), fund]));
    first.declaration = Some(declaration);
    let pay = |nonce| body(sender, nonce, L1Action::Transfers(vec![payment(123)]));
    let implicit = body(guardian, 0, L1Action::Transfers(vec![payment(17)]));
    let mut both = pay(4);
    both.signer_set = L1SignerSet::Both;
    let mut recovery = body(sender, 5, rotate(original));
    recovery.signer_set = L1SignerSet::Guardian;
    let owner = |body, index| transaction(body, scheme, Some(index), None);
    Ok(json!({
        "scheme": scheme.name(), "sender": hex(sender), "recipient": hex(RECIPIENT),
        "original": hex(original), "rotated": hex(rotated), "guardian": hex(guardian),
        "watchtower": watchtower(setup, scheme, original)?,
        "first": owner(first, 0)?,
        "rotate": owner(body(sender, 1, rotate(rotated)), 0)?,
        "stale": owner(pay(2), 0)?,
        "second": owner(pay(2), 1)?,
        "alert": owner(body(sender, 3, L1Action::Alert(1)), 1)?,
        "implicit": owner(implicit, 2)?,
        "protect": owner(body(sender, 3, protect(guardian)), 1)?,
        "alone": owner(pay(4), 1)?,
        "both": transaction(both, scheme, Some(1), Some(2))?,
        "recover": transaction(recovery, scheme, None, Some(2))?,
        "cancel": owner(body(sender, 6, L1Action::ChangeDefinition(Default::default())), 1)?,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let setup = std::env::args_os()
        .nth(1)
        .ok_or("expected l1_watchtower path")?;
    // These are the schemes supported by the pinned public node.
    for tag in 1..=3 {
        println!("{}", scenario(L1Scheme::from_tag(tag)?, &setup)?);
    }
    Ok(())
}
