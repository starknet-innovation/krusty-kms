//! Build as a ledger_core example on the pinned public devnet revision.
//! Input is the three public BIP-39 test wallet seeds supplied by l1-wallet-vectors.py.
use ledger_core::{
    AccountDefinition, AccountDelays, Action, ActionBody, Address, AlertLevel, Amount, BoundedVec,
    BySignerSet, DefinitionChange, Encode, KeyHash, NetworkId, Nonce, RecoveryDelay,
    SignatureScheme, SignerSet, SigningKey, Transaction, Transfer, Transfers,
};
use sha2::{Digest, Sha256};
use std::io::Read;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn test_key(scheme: SignatureScheme) -> SigningKey {
    let mut seed = [0; 48];
    std::io::stdin().read_exact(&mut seed).unwrap();
    SigningKey::from_seed(scheme, &seed).unwrap()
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

fn maximal_definition(owner: &SigningKey, guardian: &SigningKey) -> AccountDefinition {
    let mut keys: Vec<_> = (1..=7).map(|i| KeyHash::from([i; 32])).collect();
    keys.push(owner.public_key().key_hash());
    keys.sort();
    AccountDefinition::new(
        keys,
        1,
        AccountDelays::new(180, 300, RecoveryDelay::After(3600)).unwrap(),
        (10..=17).map(|i| Address::from([i; 32])).collect(),
        Some(guardian.address()),
    )
    .unwrap()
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
    let fields = [
        format!(r#""name": "{name}""#),
        format!(r#""guardian_tag": {}"#, guardian.scheme().encode()[0]),
        format!(r#""body": "{}""#, hex(&tx.action_body().encode())),
        format!(r#""hash": "{}""#, hex(&tx.tx_hash().encode())),
        format!(
            r#""signed_sha256": "{}""#,
            hex(&Sha256::digest(tx.encode()))
        ),
    ];
    format!("  {{\n    {}\n  }}", fields.join(",\n    "))
}

fn main() {
    let owner = test_key(SignatureScheme::SlhBlake2s128f);
    let guardian = test_key(SignatureScheme::SlhBlake2s128f);
    let alternate = test_key(SignatureScheme::SlhDsaSha2_128f);
    let mut rows = vec![];
    let mut add = |name: &str, body, key: &SigningKey| rows.push(record(name, body, &owner, key));
    let base = ActionBody {
        version: Default::default(),
        network: NetworkId(0x0807060504030201),
        sender: owner.address(),
        nonce: Nonce(0),
        price: Amount(0x10000000000000001),
        priority: Amount(2),
        signer_set: SignerSet::Owner,
        action: transfers(1),
    };
    add("transfer", base.clone(), &guardian);
    add(
        "max_transfers",
        ActionBody {
            network: NetworkId(u64::MAX),
            signer_set: SignerSet::Both,
            action: transfers(16),
            ..base.clone()
        },
        &guardian,
    );
    add(
        "mixed",
        ActionBody {
            signer_set: SignerSet::Both,
            ..base.clone()
        },
        &alternate,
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
            &guardian,
        );
    }
    for level in AlertLevel::ALL {
        add(
            &format!("alert_{}", level.number()),
            ActionBody {
                action: Action::Alert(level),
                ..base.clone()
            },
            &guardian,
        );
    }
    let minimal = AccountDefinition::initial(owner.address());
    let maximal = maximal_definition(&owner, &guardian);
    println!(
        r#"{{"minimal":"{}","maximal":"{}","actions":[{}]}}"#,
        hex(&minimal.encode()),
        hex(&maximal.encode()),
        rows.join(",")
    );
}
