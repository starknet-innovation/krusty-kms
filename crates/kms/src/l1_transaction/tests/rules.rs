//! Each rule, both ways: a body that breaks it does not encode, and its
//! encoding as the reference would write it does not decode.

use super::*;

/// Transfers of `amounts` to the addresses 1, 2 and so on.
fn transfers(triplet: u8, amounts: &[u128]) -> L1TransactionBody {
    let transfer = |(i, &amount): (usize, &u128)| L1Transfer {
        recipient: address((i as u8).wrapping_add(1)),
        amount,
    };
    body(L1Action::Transfers {
        triplet,
        token_id: L1TokenId::Strk,
        transfers: amounts.iter().enumerate().map(transfer).collect(),
    })
}

/// A transfer of one unit to each of `recipients`, in that order.
fn paying(recipients: &[u8]) -> L1TransactionBody {
    let transfer = |&byte| L1Transfer {
        recipient: address(byte),
        amount: 1,
    };
    body(L1Action::Transfers {
        triplet: 0,
        token_id: L1TokenId::Strk,
        transfers: recipients.iter().map(transfer).collect(),
    })
}

/// Two keys, a guardian and two watchers: room to break each rule alone.
fn policy() -> L1AccountPolicy {
    L1AccountPolicy {
        keys: vec![
            key(public_key(1, 1), Some(public_key(2, 5))),
            key(public_key(1, 2), None),
        ],
        transfer_triplets: vec![row(false, 1, 0), row(true, 2, 8)],
        change_config_triplets: vec![row(false, 2, 11)],
        guardian: Some(address(0x20)),
        watchers: vec![address(0x10), address(0x11)],
        threshold_as_guardian: Some(2),
        threshold_as_watcher: Some(1),
        delayed_fee_cap: 1,
    }
}

/// `policy()` after `edit`, as a policy change.
fn edited(edit: impl FnOnce(&mut L1AccountPolicy)) -> L1TransactionBody {
    let mut policy = policy();
    edit(&mut policy);
    change(0, policy)
}

fn broken_keys() -> Vec<(L1TransactionBody, &'static str)> {
    let thirteen = (1..=13).map(|i| key(public_key(1, i), None)).collect();
    vec![
        (edited(|p| p.keys.clear()), "no key"),
        (edited(|p| p.keys = thirteen), "13 keys"),
        (
            edited(|p| p.keys[0].second = Some(public_key(4, 5))),
            "hash with the same function",
        ),
        (
            edited(|p| p.keys[1] = key(public_key(2, 2), Some(public_key(3, 6)))),
            "hash with the same function",
        ),
        (edited(|p| p.keys.swap(0, 1)), "not in increasing order"),
        (
            edited(|p| p.keys[1].first = public_key(1, 1)),
            "not in increasing order",
        ),
        (
            edited(|p| p.keys[1].second = Some(public_key(2, 5))),
            "in the policy twice",
        ),
    ]
}

fn broken_triplets_and_roles() -> Vec<(L1TransactionBody, &'static str)> {
    vec![
        (
            edited(|p| p.transfer_triplets.clear()),
            "no transfer triplet",
        ),
        (
            edited(|p| p.change_config_triplets.clear()),
            "no policy change triplet",
        ),
        (
            edited(|p| p.transfer_triplets = (0..7).map(|i| row(false, 1, i)).collect()),
            "7 transfer triplets",
        ),
        (
            edited(|p| p.change_config_triplets = (0..7).map(|i| row(false, 1, i)).collect()),
            "7 policy change triplets",
        ),
        (
            edited(|p| p.transfer_triplets[0] = row(false, 0, 0)),
            "no one signs",
        ),
        (
            edited(|p| p.transfer_triplets.push(row(false, 1, 0))),
            "listed twice",
        ),
        (
            edited(|p| p.change_config_triplets[0] = row(false, 3, 0)),
            "3 owners, above the policy's 2 keys",
        ),
        (
            edited(|p| p.guardian = None),
            "a guardian the policy does not name",
        ),
        (
            edited(|p| p.transfer_triplets[0] = row(false, 1, 9)),
            "more than a week",
        ),
        (
            edited(|p| p.watchers = (1..=7).map(address).collect()),
            "7 watchers",
        ),
        (edited(|p| p.watchers.swap(0, 1)), "watchers that are not"),
        (
            edited(|p| p.watchers[1] = address(0x10)),
            "watchers that are not",
        ),
        (
            edited(|p| p.threshold_as_guardian = Some(0)),
            "role threshold of 0",
        ),
        (
            edited(|p| p.threshold_as_guardian = Some(3)),
            "role threshold of 3",
        ),
        (edited(|p| p.threshold_as_guardian = Some(7)), "above the 6"),
        (
            edited(|p| p.threshold_as_watcher = Some(0)),
            "role threshold of 0",
        ),
        (
            edited(|p| p.threshold_as_watcher = Some(3)),
            "role threshold of 3",
        ),
        (
            edited(|p| p.guardian = Some(address(0xaa))),
            "its own guardian",
        ),
        (change(6, policy()), "triplet 6"),
    ]
}

/// A transfer can wait by its triplet alone, or by a watcher alone.
fn broken_fee_caps() -> Vec<(L1TransactionBody, &'static str)> {
    vec![
        (
            edited(|p| {
                p.watchers.clear();
                p.delayed_fee_cap = 0;
            }),
            "fee cap of zero",
        ),
        (
            edited(|p| {
                p.transfer_triplets.pop();
                p.delayed_fee_cap = 0;
            }),
            "fee cap of zero",
        ),
    ]
}

#[test]
fn bodies_that_break_a_rule_neither_encode_nor_decode() {
    let mut rules = vec![
        (transfers(6, &[1]), "triplet 6"),
        (transfers(0, &[1; 17]), "17 transfers"),
        (transfers(0, &[1, 0]), "no amount"),
        (with_metadata([7; 32], transfers(0, &[0])), "no amount"),
        // The sender is 0xaa.
        (paying(&[0xaa]), "to the sender"),
        (paying(&[2, 1, 0xaa]), "to the sender"),
        (paying(&[2, 2, 3]), "do not strictly increase"),
        (paying(&[1, 3, 2]), "do not strictly increase"),
    ];
    for tag in [1, 2, 10, 11] {
        rules.push((alert(tag), "alert level"));
    }
    rules.extend(broken_keys());
    rules.extend(broken_triplets_and_roles());
    rules.extend(broken_fee_caps());
    for (body, why) in rules {
        let error = body.check().unwrap_err();
        assert!(matches!(error, KmsError::SerializationError(_)), "{why}");
        assert!(error.to_string().contains(why), "{error}");
        assert_eq!(body.encode().unwrap_err().to_string(), error.to_string());
        assert_eq!(
            body.tx_hash(L1ChainId::DEVNET).unwrap_err().to_string(),
            error.to_string()
        );

        let error = L1TransactionBody::decode(&body.write()).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

/// A list too long for its one-byte count is refused, not written with a
/// count that wraps.
#[test]
fn lists_past_a_one_byte_count_do_not_encode() {
    let long = [
        (transfers(0, &[1; 256]), "256 transfers"),
        (transfers(0, &[1; 257]), "257 transfers"),
        (
            edited(|p| p.watchers = vec![address(1); 256]),
            "256 watchers",
        ),
        (
            edited(|p| p.transfer_triplets = vec![row(false, 1, 0); 256]),
            "256 transfer triplets",
        ),
        (
            edited(|p| p.keys = vec![key(public_key(1, 1), None); 256]),
            "256 keys",
        ),
    ];
    for (body, why) in long {
        let error = body.tx_hash(L1ChainId::DEVNET).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    }
}

/// What sits next to each rule and keeps it.
#[test]
fn bodies_at_the_edge_of_a_rule_encode() {
    let kept = [
        change(0, policy()),
        change(5, policy()),
        transfers(5, &[1; 16]),
        transfers(0, &[]),
        // Either side of the sender, and the order is of whole addresses,
        // from the first byte: as little-endian integers the second pair would
        // descend.
        paying(&[0xa9, 0xab]),
        body(L1Action::Transfers {
            triplet: 0,
            token_id: L1TokenId::Strk,
            transfers: [[1, 0xff], [2, 0]]
                .map(|[first, rest]| {
                    let mut recipient = address(rest);
                    recipient[0] = first;
                    L1Transfer {
                        recipient,
                        amount: 1,
                    }
                })
                .to_vec(),
        }),
        body(L1Action::Transfers {
            triplet: 0,
            token_id: L1TokenId::Strk,
            transfers: [[0xaa, 0], [0xaa, 1]]
                .map(|[first, last]| {
                    let mut recipient = address(first);
                    recipient[31] = last;
                    L1Transfer {
                        recipient,
                        amount: 1,
                    }
                })
                .to_vec(),
        }),
        // A policy change may wait any time; a transfer, a week.
        edited(|p| p.transfer_triplets[0] = row(false, 1, 8)),
        edited(|p| p.change_config_triplets[0] = row(false, 1, 11)),
        // The guardian alone, and the same row for both actions.
        edited(|p| p.transfer_triplets[0] = row(true, 0, 0)),
        edited(|p| p.change_config_triplets[0] = row(false, 1, 0)),
        // The sender watches itself, and the guardian is a watcher too.
        edited(|p| p.watchers = vec![address(0x20), address(0xaa)]),
        // The same bytes under another scheme are another public key.
        edited(|p| p.keys[1].second = Some(public_key(3, 5))),
        // No fee cap, when only a policy change can wait.
        edited(|p| {
            p.transfer_triplets.pop();
            p.watchers.clear();
            p.delayed_fee_cap = 0;
        }),
        // No guardian, when no triplet asks for one.
        edited(|p| {
            p.guardian = None;
            p.transfer_triplets.pop();
        }),
    ];
    for body in kept {
        let encoding = body.encode().unwrap();
        assert_eq!(L1TransactionBody::decode(&encoding).unwrap(), body);
    }
}
