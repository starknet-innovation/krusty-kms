//! Build as a ledger_core example on the pinned public devnet revision.
//! Input is the two public BIP-39 test wallet seeds supplied by l1-wallet-vectors.py.
use ledger_core::{
    AccountDeclaration, AccountDefinition, AccountDelays, Action, ActionBody, Address, AlertLevel,
    Amount, BoundedVec, BySignerSet, DefinitionChange, Encode, KeyHash, NetworkId, Nonce,
    RecoveryDelay, Salt, SignatureScheme, SignerSet, SigningKey, Transaction, Transfer, Transfers,
};
use sha2::{Digest, Sha256};
use std::io::Read;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn test_key() -> SigningKey {
    let mut seed = [0; 48];
    std::io::stdin().read_exact(&mut seed).unwrap();
    SigningKey::from_seed(SignatureScheme::SlhBlake2s128f, &seed).unwrap()
}

fn transfers(count: u8) -> Action {
    let list = (1..=count)
        .map(|i| Transfer {
            recipient: Address::from([i; 32]),
            amount: Amount((1 << 100) + u128::from(i)),
        })
        .collect();
    Action::Transfers(Transfers::new(list).unwrap())
}

fn declaration(owner: &SigningKey, guardian: &SigningKey) -> AccountDeclaration {
    let mut keys: Vec<_> = (1..=7).map(|i| KeyHash::from([i; 32])).collect();
    keys.push(owner.public_key().key_hash());
    keys.sort();
    AccountDeclaration {
        definition: AccountDefinition::new(
            keys,
            1,
            AccountDelays::new(180, 300, RecoveryDelay::After(3600)).unwrap(),
            (10..=17).map(|i| Address::from([i; 32])).collect(),
            Some(guardian.address()),
        )
        .unwrap(),
        salt: Salt([0xa5; 32]),
    }
}

fn changes(guardian: &SigningKey) -> [(&'static str, SignerSet, DefinitionChange); 4] {
    let full = DefinitionChange {
        key_hashes: Some(
            BoundedVec::new((1..=8).map(|i| KeyHash::from([i; 32])).collect()).unwrap(),
        ),
        threshold: Some(2),
        transfer_delay_seconds: Some(180),
        owner_delay_seconds: Some(300),
        recovery_delay: Some(RecoveryDelay::After(3600)),
        watchtowers: Some(
            BoundedVec::new((10..=17).map(|i| Address::from([i; 32])).collect()).unwrap(),
        ),
        guardian: Some(Some(guardian.address())),
    };
    let clear = DefinitionChange {
        watchtowers: Some(BoundedVec::new(vec![]).unwrap()),
        recovery_delay: Some(RecoveryDelay::Never),
        guardian: Some(None),
        ..DefinitionChange::default()
    };
    let recovery = DefinitionChange {
        key_hashes: Some(BoundedVec::new(vec![KeyHash::from([0xab; 32])]).unwrap()),
        threshold: Some(1),
        ..DefinitionChange::default()
    };
    [
        ("set", SignerSet::Owner, full),
        ("clear", SignerSet::Both, clear),
        ("recover", SignerSet::Guardian, recovery),
        ("cancel", SignerSet::Owner, DefinitionChange::default()),
    ]
}

fn record(name: &str, body: ActionBody, owner: &SigningKey, guardian: &SigningKey) -> String {
    body.check().unwrap();
    let digest = body.action_hash();
    let sign = |key: &SigningKey| key.authorize_tx(&digest).unwrap();
    let authorization = match body.signer_set {
        SignerSet::Owner => BySignerSet::Owner(sign(owner)),
        SignerSet::Both => BySignerSet::Both {
            owner: sign(owner),
            custodian: sign(guardian),
        },
        SignerSet::Guardian => BySignerSet::Guardian(sign(guardian)),
    };
    let tx = Transaction::Action {
        body: Box::new(body),
        authorization,
    };
    tx.verify_signatures().unwrap();
    let mut fields = vec![
        format!(r#""name": "{name}""#),
        format!(r#""body": "{}""#, hex(&tx.action_body().encode())),
        format!(r#""hash": "{}""#, hex(&tx.tx_hash().encode())),
        format!(
            r#""signed_sha256": "{}""#,
            hex(&Sha256::digest(tx.encode()))
        ),
    ];
    if let Some(declaration) = &tx.action_body().declaration {
        fields.push(format!(
            r#""definition": "{}""#,
            hex(&declaration.definition.encode())
        ));
        fields.push(format!(
            r#""address": "{}""#,
            hex(&declaration.address().encode())
        ));
    }
    format!("  {{\n    {}\n  }}", fields.join(",\n    "))
}

fn main() {
    let owner = test_key();
    let guardian = test_key();
    let mut rows = vec![];
    let mut add = |name: &str, body| rows.push(record(name, body, &owner, &guardian));
    let base = ActionBody {
        version: Default::default(),
        network: NetworkId(0x0807060504030201),
        sender: owner.address(),
        nonce: Nonce(0),
        price: Amount(0x10000000000000001),
        priority: Amount(2),
        signer_set: SignerSet::Owner,
        declaration: None,
        action: transfers(1),
    };
    add("transfer", base.clone());
    let full = declaration(&owner, &guardian);
    add(
        "declared",
        ActionBody {
            network: NetworkId(u64::MAX),
            sender: full.address(),
            declaration: Some(full),
            signer_set: SignerSet::Both,
            action: transfers(16),
            ..base.clone()
        },
    );
    let minimal = AccountDeclaration {
        definition: AccountDefinition::single_key(owner.public_key().key_hash()),
        salt: Salt([0; 32]),
    };
    add(
        "minimal",
        ActionBody {
            sender: minimal.address(),
            declaration: Some(minimal),
            ..base.clone()
        },
    );
    for (name, signer_set, change) in changes(&guardian) {
        add(
            name,
            ActionBody {
                nonce: Nonce(1 << 63),
                signer_set,
                action: Action::ChangeDefinition(change),
                ..base.clone()
            },
        );
    }
    for level in AlertLevel::ALL {
        add(
            &format!("alert_{}", level.number()),
            ActionBody {
                action: Action::Alert(level),
                ..base.clone()
            },
        );
    }
    println!("[\n{}\n]", rows.join(",\n"));
}
