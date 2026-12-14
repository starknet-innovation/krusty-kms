//! Starknet L1 transaction body checks.
//! `tests/fixtures/l1_transaction_vectors.json` is the output of
//! `tools/l1-transaction-vectors.py`, a second implementation of the format
//! written from the reference's source. [`cases`] builds the same bodies.

use super::*;
use serde::Deserialize;
use std::collections::BTreeMap;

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
    assert_eq!(encoding, expected);
    assert_eq!(encoding.len(), 135);
}

#[test]
fn the_hash_commits_to_every_field() {
    let base = one_transfer();
    let hash = base.tx_hash().unwrap();
    let mut changed = vec![base.clone(); 7];
    changed[0].network = 2;
    changed[1].sender = address(0xab);
    changed[2].nonce = 8;
    changed[3].price = 2_000_000_001;
    changed[4].priority = 1;
    changed[5].signer_set = L1SignerSet::Both;
    changed[6].action = L1Action::Alert(1);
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

/// A valid encoding with the byte at `at` replaced.
fn with_byte(valid: &[u8], at: usize, byte: u8) -> Vec<u8> {
    let mut bytes = valid.to_vec();
    bytes[at] = byte;
    bytes
}

/// A body that breaks a rule, encoded as the reference would encode it: the
/// decoder must hold it to the same rule.
#[test]
fn encodings_of_bodies_that_break_a_rule_do_not_decode() {
    // In a transfer the signer set is at 81, the action at 82, the count at
    // 83 and the amount at 119.
    let valid = one_transfer().encode().unwrap();
    let mut zero_amount = valid.clone();
    zero_amount[119..].fill(0);
    let mut no_transfers = valid[..83].to_vec();
    no_transfers.extend_from_slice(&[0; 4]);
    let alert = |signer_set: u8, level: u8| {
        let mut bytes = valid[..81].to_vec();
        bytes.extend_from_slice(&[signer_set, 2, level]);
        bytes
    };
    assert_eq!(
        L1ActionBody::decode(&alert(0, 3)).unwrap(),
        owner(L1Action::Alert(3))
    );
    let mut broken = vec![
        (zero_amount, "no amount"),
        (no_transfers, "no recipient"),
        (with_byte(&valid, 81, 2), "only a recovery"),
        (alert(0, 4), "alert level"),
        (alert(1, 1), "not signed with"),
        (alert(2, 1), "only a recovery"),
    ];
    // An owner's change is valid whatever it names: signed by the guardian
    // alone, the same bytes are not.
    for change in recoveries_that_name_another_field() {
        let bytes = owner(L1Action::ChangeDefinition(change)).encode().unwrap();
        broken.push((with_byte(&bytes, 81, 2), "a recovery changes only"));
    }
    for (bytes, why) in broken {
        let error = L1ActionBody::decode(&bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

#[test]
fn malformed_bytes_do_not_decode() {
    let valid = one_transfer().encode().unwrap();
    let mut trailing = valid.clone();
    trailing.push(0);
    // A change starts at 83 with the key hashes' option byte, then their
    // count. It ends with the guardian's byte and address.
    let change = owner(L1Action::ChangeDefinition(change_everything()))
        .encode()
        .unwrap();
    let malformed = [
        (vec![], "end early"),
        (with_byte(&valid, 0, 0), "version 0"),
        (with_byte(&valid, 0, 2), "version 2"),
        (with_byte(&valid, 81, 3), "signer set byte 3"),
        (with_byte(&valid, 82, 3), "action byte 3"),
        (with_byte(&valid, 83, 17), "17 transfers"),
        (with_byte(&valid, 86, 1), "16777217 transfers"),
        (with_byte(&valid, 83, 2), "end early"),
        (valid[..valid.len() - 1].to_vec(), "end early"),
        (trailing, "bytes after the body"),
        (with_byte(&change, 83, 2), "before the optional key hashes"),
        (with_byte(&change, 84, 9), "9 key hashes"),
        // The watchtowers' count follows 3 key hashes, the threshold, two
        // delays, the recovery delay and its own option byte.
        (
            with_byte(&change, 88 + 3 * 32 + 2 + 9 + 9 + 10 + 1, 9),
            "9 watchtowers",
        ),
        (
            with_byte(&change, change.len() - 33, 3),
            "guardian change byte 3",
        ),
    ];
    for (bytes, why) in malformed {
        let error = L1ActionBody::decode(&bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

/// Every prefix of a valid encoding is refused, and every single-byte change
/// to one is either refused or decodes to a body that encodes back to the
/// same bytes.
#[test]
fn decoding_is_canonical_and_never_panics() {
    for (name, body) in cases() {
        let valid = body.encode().unwrap();
        for end in 0..valid.len() {
            assert!(L1ActionBody::decode(&valid[..end]).is_err(), "{name} {end}");
        }
        for at in 0..valid.len() {
            for byte in [0, 1, 2, 3, 0xff] {
                let bytes = with_byte(&valid, at, byte);
                if let Ok(decoded) = L1ActionBody::decode(&bytes) {
                    assert_eq!(decoded.encode().unwrap(), bytes, "{name} {at}");
                }
            }
        }
    }
}
