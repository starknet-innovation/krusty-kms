//! Starknet L1 transaction body checks.
//! `tests/fixtures/l1_transaction_vectors.json` is the output of
//! `tools/l1-transaction-vectors.py`, a second implementation of the format
//! written from the reference's source. [`cases`] builds the same bodies.

use super::*;
use crate::L1Scheme;
use ::blake2::{Blake2s256, Digest};
use serde::Deserialize;
use std::collections::BTreeMap;

mod decoding;
mod hash;
mod reference;
mod rules;

const VECTORS: &str = include_str!("../../tests/fixtures/l1_transaction_vectors.json");

#[derive(Deserialize)]
struct Vector {
    chain_id: String,
    encoding: String,
    tx_hash: String,
}

#[derive(Deserialize)]
struct Fixture {
    vectors: BTreeMap<String, Vector>,
}

pub(super) fn address(byte: u8) -> [u8; L1_HASH_BYTES] {
    [byte; L1_HASH_BYTES]
}

fn body(action: L1Action) -> L1TransactionBody {
    L1TransactionBody {
        sender: address(0xaa),
        nonce: 7,
        price: 2_000_000_000,
        action,
        metadata: None,
    }
}

fn with_metadata(metadata: [u8; 32], body: L1TransactionBody) -> L1TransactionBody {
    L1TransactionBody {
        metadata: Some(metadata),
        ..body
    }
}

fn one_transfer() -> L1TransactionBody {
    body(L1Action::Transfers {
        triplet: 0,
        token_id: L1TokenId::Strk,
        transfers: vec![L1Transfer {
            recipient: address(1),
            amount: 1_000_000_000_000_000_000,
        }],
    })
}

/// The public key of the scheme with that tag whose bytes are all `byte`.
fn public_key(tag: u8, byte: u8) -> L1PublicKey {
    L1PublicKey {
        scheme: L1Scheme::from_tag(tag).unwrap(),
        bytes: [byte; 32],
    }
}

fn key(first: L1PublicKey, second: Option<L1PublicKey>) -> L1LogicalKey {
    L1LogicalKey { first, second }
}

fn row(guardian_required: bool, owner_threshold: u8, delay: u8) -> L1Triplet {
    L1Triplet {
        guardian_required,
        owner_threshold,
        delay: L1Delay::from_tag(delay).unwrap(),
    }
}

fn change(triplet: u8, policy: L1AccountPolicy) -> L1TransactionBody {
    body(L1Action::ChangePolicy { triplet, policy })
}

/// Every list at its cap, every option present.
fn full_policy() -> L1AccountPolicy {
    L1AccountPolicy {
        keys: (1..=12)
            .map(|i| key(public_key(1, i), Some(public_key(2, 0x40 + i))))
            .collect(),
        transfer_triplets: vec![
            row(false, 1, 0),
            row(false, 12, 8),
            row(true, 0, 1),
            row(true, 1, 2),
            row(true, 12, 3),
            row(false, 2, 4),
        ],
        change_config_triplets: vec![
            row(false, 1, 11),
            row(true, 0, 10),
            row(true, 12, 9),
            row(false, 12, 0),
            row(true, 3, 5),
            row(false, 3, 6),
        ],
        guardian: Some(address(0x20)),
        watchers: (0x10..0x16).map(address).collect(),
        threshold_as_guardian: Some(6),
        threshold_as_watcher: Some(12),
        delayed_fee_cap: u128::MAX,
    }
}

/// Keys of every scheme, in both orders of hash function, and the sender as
/// its own watcher.
fn mixed_scheme_policy() -> L1AccountPolicy {
    L1AccountPolicy {
        keys: vec![
            key(public_key(2, 3), Some(public_key(4, 1))),
            key(public_key(3, 0), None),
            key(public_key(4, 9), Some(public_key(3, 8))),
        ],
        transfer_triplets: vec![row(false, 2, 0)],
        change_config_triplets: vec![row(false, 3, 7)],
        guardian: None,
        watchers: vec![address(0xaa)],
        threshold_as_guardian: None,
        threshold_as_watcher: Some(1),
        delayed_fee_cap: 1,
    }
}

fn guardian_only_policy() -> L1AccountPolicy {
    L1AccountPolicy {
        transfer_triplets: vec![row(true, 0, 0)],
        change_config_triplets: vec![row(true, 0, 0), row(false, 1, 11)],
        guardian: Some(address(0x20)),
        threshold_as_guardian: None,
        delayed_fee_cap: 0,
        ..L1AccountPolicy::single_key(public_key(1, 1))
    }
}

fn alert(tag: u8) -> L1TransactionBody {
    body(L1Action::Alert(L1Delay::from_tag(tag).unwrap()))
}

/// The fixture's bodies, by name.
pub(super) fn cases() -> Vec<(&'static str, L1TransactionBody)> {
    let sixteen = (1..=16)
        .map(|i| L1Transfer {
            recipient: address(i),
            amount: u128::MAX - u128::from(i) + 1,
        })
        .collect();
    let single_key = L1AccountPolicy::single_key(public_key(2, 1));
    vec![
        ("one_transfer", one_transfer()),
        (
            "sixteen_transfers",
            L1TransactionBody {
                nonce: u64::MAX,
                price: u128::MAX,
                ..body(L1Action::Transfers {
                    triplet: 5,
                    token_id: L1TokenId::Strk,
                    transfers: sixteen,
                })
            },
        ),
        ("single_key_policy", change(0, single_key)),
        ("full_policy", change(5, full_policy())),
        ("mixed_scheme_policy", change(1, mixed_scheme_policy())),
        ("guardian_only_policy", change(0, guardian_only_policy())),
        ("alert_two_weeks", alert(9)),
        ("alert_two_hours", alert(3)),
        ("alert_clear", alert(0)),
        (
            "transfer_metadata",
            with_metadata(core::array::from_fn(|i| i as u8), one_transfer()),
        ),
        (
            "transfer_metadata_zeros",
            with_metadata([0; 32], one_transfer()),
        ),
        ("alert_metadata", with_metadata([0x5a; 32], alert(5))),
        (
            "full_policy_metadata",
            with_metadata([0x77; 32], change(5, full_policy())),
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
        let chain_id = vector.chain_id.parse().unwrap();
        let encoding = hex::decode(&vector.encoding).unwrap();
        assert_eq!(body.encode().unwrap(), encoding, "{name}");
        assert_eq!(
            hex::encode(body.tx_hash(chain_id).unwrap()),
            vector.tx_hash,
            "{name}"
        );
        assert_eq!(
            L1TransactionBody::decode(&encoding).unwrap(),
            body,
            "{name}"
        );
    }
}

/// The layout written out, so the fixture is not the only thing that says
/// where each field is.
#[test]
fn a_transfer_is_laid_out_field_by_field() {
    let encoding = one_transfer().encode().unwrap();
    // The version, then the reserved flags.
    let mut expected = vec![1, 0];
    expected.extend_from_slice(&[0xaa; 32]);
    expected.extend_from_slice(&7u64.to_le_bytes());
    expected.extend_from_slice(&2_000_000_000u128.to_le_bytes());
    // The action, the triplet's position, the token's two bytes, the count.
    expected.extend_from_slice(&[0, 0, 0, 0, 1]);
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&1_000_000_000_000_000_000u128.to_le_bytes());
    expected.extend_from_slice(&[0, 0]);
    assert_eq!(encoding, expected);
    assert_eq!(encoding.len(), 113);

    // With metadata, the last two bytes are its length and it follows.
    let metadata = [0x5a; 32];
    let with = with_metadata(metadata, one_transfer()).encode().unwrap();
    expected[111] = 32;
    expected.extend_from_slice(&metadata);
    assert_eq!(with, expected);
}

/// A policy change, likewise.
#[test]
fn a_policy_is_laid_out_field_by_field() {
    let encoding = change(1, mixed_scheme_policy()).encode().unwrap();
    let mut expected = one_transfer().encode().unwrap()[..58].to_vec();
    // The action, the triplet's position, then three keys.
    expected.extend_from_slice(&[1, 1, 3]);
    expected.extend_from_slice(&[2, 2]);
    expected.extend_from_slice(&[3; 32]);
    expected.push(4);
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&[1, 3]);
    expected.extend_from_slice(&[0; 32]);
    expected.extend_from_slice(&[2, 4]);
    expected.extend_from_slice(&[9; 32]);
    expected.push(3);
    expected.extend_from_slice(&[8; 32]);
    // One transfer triplet, one policy change triplet, no guardian.
    expected.extend_from_slice(&[1, 0, 2, 0]);
    expected.extend_from_slice(&[1, 0, 3, 7]);
    expected.push(0);
    // One watcher, no threshold as guardian, a threshold as watcher of 1.
    expected.push(1);
    expected.extend_from_slice(&[0xaa; 32]);
    expected.extend_from_slice(&[0, 1, 1]);
    // A fee cap of 1, then no metadata.
    expected.extend_from_slice(&1u128.to_le_bytes());
    expected.extend_from_slice(&[0, 0]);
    assert_eq!(encoding, expected);
}

/// The one body the reference pins in its own tests
/// (`starknet-pq-ledger-core/src/transaction_test.rs`, at `ddcd499`): its
/// bytes, and its hash on chain `DEV_42` at two triplet positions.
#[test]
fn the_body_the_reference_pins_has_its_bytes_and_hashes() {
    let transfer = |triplet| L1TransactionBody {
        sender: address(0x11),
        nonce: 7,
        price: 5,
        action: L1Action::Transfers {
            triplet,
            token_id: L1TokenId::Strk,
            transfers: vec![L1Transfer {
                recipient: address(0x33),
                amount: 1000,
            }],
        },
        metadata: None,
    };
    let chain_id = "DEV_42".parse().unwrap();
    let mut expected = vec![1, 0];
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(&7u64.to_le_bytes());
    expected.extend_from_slice(&5u128.to_le_bytes());
    expected.extend_from_slice(&[0, 2, 0, 0, 1]);
    expected.extend_from_slice(&[0x33; 32]);
    expected.extend_from_slice(&1000u128.to_le_bytes());
    expected.extend_from_slice(&[0, 0]);
    assert_eq!(transfer(2).encode().unwrap(), expected);
    assert_eq!(
        hex::encode(transfer(2).tx_hash(chain_id).unwrap()),
        "efefe3df3998667e4844c9ba9c8e7df463ae2eb96ddd5ed06b21a8704c93a945"
    );
    assert_eq!(
        hex::encode(transfer(1).tx_hash(chain_id).unwrap()),
        "481f46379cd19e71bb33d0746a3dcee46b2d935338f6a095ec0af6cea83187f1"
    );
}

/// The preimage written out: the tag framed by its length, the chain's name
/// padded to 32 bytes, then the body.
#[test]
fn the_hash_is_of_the_tag_the_chain_and_the_body() {
    let body = one_transfer();
    let mut preimage = 10u32.to_le_bytes().to_vec();
    preimage.extend_from_slice(b"SNPQ/TX/v0");
    preimage.extend_from_slice(b"SNL1_TESTNET");
    preimage.extend_from_slice(&[0; 20]);
    preimage.extend_from_slice(&body.encode().unwrap());
    let expected: [u8; 32] = Blake2s256::digest(&preimage).into();
    assert_eq!(body.tx_hash(L1ChainId::TESTNET).unwrap(), expected);
}

#[test]
fn delays_have_the_networks_tags_and_seconds() {
    let seconds = [
        0, 600, 1_800, 7_200, 21_600, 86_400, 172_800, 345_600, 604_800, 1_209_600, 2_419_200,
        4_838_400,
    ];
    for (tag, delay) in L1Delay::ALL.into_iter().enumerate() {
        assert_eq!(usize::from(delay.tag()), tag);
        assert_eq!(L1Delay::from_tag(tag as u8), Some(delay));
        assert_eq!(delay.seconds(), seconds[tag]);
        assert_eq!(delay.is_transfer_delay(), tag <= 8);
        assert_eq!(delay.is_alert_level(), tag == 0 || (3..=9).contains(&tag));
    }
    assert_eq!(L1Delay::from_tag(12), None);
    assert!(L1Delay::OneDay < L1Delay::TwoDays);
}
