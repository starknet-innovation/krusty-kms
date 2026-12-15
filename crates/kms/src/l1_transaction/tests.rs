//! Starknet L1 transaction body checks.
//! `tests/fixtures/l1_transaction_vectors.json` is the output of
//! `tools/l1-transaction-vectors.py`, a second implementation of the format
//! written from the reference's source. [`cases`] builds the same bodies.

use super::*;
use serde::Deserialize;
use std::collections::BTreeMap;

mod decoding;

const VECTORS: &str = include_str!("../../tests/fixtures/l1_transaction_vectors.json");

#[derive(Deserialize)]
struct Vector {
    encoding: String,
    tx_hash: String,
}

#[derive(Deserialize)]
struct Fixture {
    vectors: BTreeMap<String, Vector>,
}

fn address(byte: u8) -> [u8; L1_HASH_BYTES] {
    [byte; L1_HASH_BYTES]
}

fn body(signer_set: L1SignerSet, action: L1Action) -> L1ActionBody {
    L1ActionBody {
        network: 1,
        sender: address(0xaa),
        nonce: 7,
        price: 2_000_000_000,
        priority: 1_000_000_000,
        signer_set,
        action,
        metadata: None,
    }
}

fn with_metadata(metadata: [u8; 32], body: L1ActionBody) -> L1ActionBody {
    L1ActionBody {
        metadata: Some(metadata),
        ..body
    }
}

fn owner(action: L1Action) -> L1ActionBody {
    body(L1SignerSet::Owner, action)
}

fn one_transfer() -> L1ActionBody {
    owner(L1Action::Transfers(vec![L1Transfer {
        recipient: address(1),
        amount: 1_000_000_000_000_000_000,
    }]))
}

fn change_everything() -> L1DefinitionChange {
    L1DefinitionChange {
        key_hashes: Some(vec![address(1), address(2), address(3)]),
        threshold: Some(2),
        transfer_delay_seconds: Some(180),
        owner_delay_seconds: Some(86_400),
        recovery_delay: Some(L1RecoveryDelay::After(604_800)),
        watchtowers: Some(vec![address(0x10), address(0x11)]),
        guardian: L1GuardianChange::Set(address(0x20)),
    }
}

fn recovery_change() -> L1DefinitionChange {
    L1DefinitionChange {
        key_hashes: Some(vec![address(9)]),
        threshold: Some(1),
        ..Default::default()
    }
}

/// The fixture's bodies, by name.
fn cases() -> Vec<(&'static str, L1ActionBody)> {
    let sixteen = (1..=16)
        .map(|i| L1Transfer {
            recipient: address(i),
            amount: u128::MAX - u128::from(i) + 1,
        })
        .collect();
    let change = L1Action::ChangeDefinition;
    vec![
        ("one_transfer", one_transfer()),
        (
            "sixteen_transfers_both",
            L1ActionBody {
                network: u64::MAX,
                nonce: u64::MAX,
                price: u128::MAX,
                priority: u128::MAX,
                ..body(L1SignerSet::Both, L1Action::Transfers(sixteen))
            },
        ),
        ("change_nothing", owner(change(Default::default()))),
        (
            "change_everything_both",
            body(L1SignerSet::Both, change(change_everything())),
        ),
        (
            "change_full_lists",
            owner(change(L1DefinitionChange {
                key_hashes: Some((1..=8).map(address).collect()),
                threshold: Some(255),
                transfer_delay_seconds: Some(u64::MAX),
                owner_delay_seconds: Some(u64::MAX - 1),
                recovery_delay: Some(L1RecoveryDelay::After(u64::MAX - 2)),
                watchtowers: Some((0x11..=0x18).map(address).collect()),
                guardian: L1GuardianChange::Keep,
            })),
        ),
        (
            "change_clear_guardian",
            owner(change(L1DefinitionChange {
                recovery_delay: Some(L1RecoveryDelay::Never),
                guardian: L1GuardianChange::Clear,
                ..Default::default()
            })),
        ),
        (
            "recovery",
            body(L1SignerSet::Guardian, change(recovery_change())),
        ),
        ("alert_high", owner(L1Action::Alert(3))),
        ("alert_none", owner(L1Action::Alert(0))),
        (
            "transfer_metadata",
            with_metadata(core::array::from_fn(|i| i as u8), one_transfer()),
        ),
        (
            "transfer_metadata_zeros",
            with_metadata([0; 32], one_transfer()),
        ),
        (
            "recovery_metadata",
            with_metadata(
                [0xff; 32],
                body(L1SignerSet::Guardian, change(recovery_change())),
            ),
        ),
        (
            "alert_metadata",
            with_metadata([0x5a; 32], owner(L1Action::Alert(2))),
        ),
        (
            "change_everything_both_metadata",
            with_metadata(
                [0x77; 32],
                body(L1SignerSet::Both, change(change_everything())),
            ),
        ),
    ]
}

#[test]
fn bodies_encode_hash_and_decode_as_the_second_implementation_does() {
    let fixture: Fixture = serde_json::from_str(VECTORS).unwrap();
    let cases = cases();
    assert_eq!(cases.len(), fixture.vectors.len());
    for (name, body) in cases {
        let vector = &fixture.vectors[name];
        let encoding = hex::decode(&vector.encoding).unwrap();
        assert_eq!(body.encode().unwrap(), encoding, "{name}");
        assert_eq!(
            hex::encode(body.tx_hash().unwrap()),
            vector.tx_hash,
            "{name}"
        );
        assert_eq!(L1ActionBody::decode(&encoding).unwrap(), body, "{name}");
    }
}

/// The layout written out, so the fixture is not the only thing that says
/// where each field is.
#[test]
fn a_transfer_is_laid_out_field_by_field() {
    let encoding = one_transfer().encode().unwrap();
    let mut expected = vec![1];
    expected.extend_from_slice(&1u64.to_le_bytes());
    expected.extend_from_slice(&[0xaa; 32]);
    expected.extend_from_slice(&7u64.to_le_bytes());
    expected.extend_from_slice(&2_000_000_000u128.to_le_bytes());
    expected.extend_from_slice(&1_000_000_000u128.to_le_bytes());
    expected.extend_from_slice(&[0, 0]);
    expected.extend_from_slice(&1u32.to_le_bytes());
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&1_000_000_000_000_000_000u128.to_le_bytes());
    expected.push(0);
    assert_eq!(encoding, expected);
    assert_eq!(encoding.len(), 136);

    // With metadata, the last byte becomes 1 and the 32 bytes follow.
    let metadata = [0x5a; 32];
    let with = with_metadata(metadata, one_transfer()).encode().unwrap();
    *expected.last_mut().unwrap() = 1;
    expected.extend_from_slice(&metadata);
    assert_eq!(with, expected);
}

#[test]
fn the_hash_commits_to_every_field() {
    let base = one_transfer();
    let hash = base.tx_hash().unwrap();
    let mut changed = vec![base.clone(); 9];
    changed[0].network = 2;
    changed[1].sender = address(0xab);
    changed[2].nonce = 8;
    changed[3].price = 2_000_000_001;
    changed[4].priority = 1;
    changed[5].signer_set = L1SignerSet::Both;
    changed[6].action = L1Action::Alert(1);
    changed[7].metadata = Some([0; 32]);
    changed[8].metadata = Some([1; 32]);
    assert_ne!(changed[7].tx_hash().unwrap(), changed[8].tx_hash().unwrap());
    for other in changed {
        assert_ne!(other.tx_hash().unwrap(), hash, "{other:?}");
    }
}

fn refused(body: &L1ActionBody) -> String {
    let error = body.check().unwrap_err();
    assert!(matches!(error, KmsError::SerializationError(_)));
    assert_eq!(body.encode().unwrap_err().to_string(), error.to_string());
    assert_eq!(body.tx_hash().unwrap_err().to_string(), error.to_string());
    error.to_string()
}

fn transfers(amounts: &[u128]) -> L1Action {
    let transfer = |&amount| L1Transfer {
        recipient: address(1),
        amount,
    };
    L1Action::Transfers(amounts.iter().map(transfer).collect())
}

fn guardian(action: L1Action) -> L1ActionBody {
    body(L1SignerSet::Guardian, action)
}

/// A recovery that names one more field than it may, once per such field.
fn recoveries_that_name_another_field() -> Vec<L1DefinitionChange> {
    let mut changes = vec![recovery_change(); 5];
    changes[0].transfer_delay_seconds = Some(1);
    changes[1].owner_delay_seconds = Some(1);
    changes[2].recovery_delay = Some(L1RecoveryDelay::Never);
    changes[3].watchtowers = Some(vec![]);
    changes[4].guardian = L1GuardianChange::Clear;
    changes
}

#[test]
fn bodies_that_break_a_rule_do_not_encode() {
    let lists = |key_hashes: usize, watchtowers: usize| {
        owner(L1Action::ChangeDefinition(L1DefinitionChange {
            key_hashes: Some(vec![address(1); key_hashes]),
            watchtowers: Some(vec![address(1); watchtowers]),
            ..Default::default()
        }))
    };
    let mut rules = vec![
        (owner(transfers(&[])), "no recipient"),
        (owner(transfers(&[1; 17])), "more transfers"),
        (owner(transfers(&[1, 0])), "no amount"),
        (owner(L1Action::Alert(4)), "alert level"),
        (
            body(L1SignerSet::Both, L1Action::Alert(1)),
            "not signed with",
        ),
        (guardian(L1Action::Alert(1)), "only a recovery"),
        (guardian(transfers(&[1])), "only a recovery"),
        (lists(9, 0), "9 key hashes"),
        (lists(8, 9), "9 watchtowers"),
    ];
    for change in recoveries_that_name_another_field() {
        let recovery = guardian(L1Action::ChangeDefinition(change));
        rules.push((recovery, "a recovery changes only"));
    }
    for (body, why) in rules {
        let error = refused(&body);
        assert!(error.contains(why), "{error}");
    }
    lists(8, 8).encode().unwrap();
    for change in [recovery_change(), Default::default()] {
        guardian(L1Action::ChangeDefinition(change))
            .encode()
            .unwrap();
    }
}
