use super::support::{body, signed, signed_with_guardian, vectors};
use krusty_kms::l1_devnet::*;
use krusty_kms_common::KmsError;
use sha2::{Digest, Sha256};

#[test]
fn actions_and_signatures_match_public_ledger_core() {
    for case in vectors() {
        let bytes = hex::decode(case.body).unwrap();
        let action = ActionBody::decode(&bytes).unwrap();
        assert_eq!(action.encode().unwrap(), bytes, "{}", case.name);
        assert_eq!(hex::encode(action.tx_hash().unwrap()), case.hash);
        assert_eq!(
            hex::encode(ActionBody::hash_encoded(&bytes).unwrap()),
            case.hash
        );
        let scheme = krusty_kms::L1Scheme::from_tag(case.guardian_tag).unwrap();
        let tx = signed_with_guardian(action, scheme);
        let encoded = tx.encode().unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&encoded)),
            case.signed_sha256,
            "{}",
            case.name
        );
        let assembled =
            Transaction::encode_parts(&bytes, tx.owner.as_deref(), tx.guardian.as_deref());
        assert_eq!(assembled.unwrap(), encoded, "{}", case.name);
        assert_eq!(Transaction::decode(&encoded).unwrap(), tx);
    }
}

#[test]
fn every_truncation_fails_and_only_canonical_bytes_round_trip() {
    for case in vectors() {
        let mut bytes = hex::decode(case.body).unwrap();
        for end in 0..bytes.len() {
            assert!(
                ActionBody::decode(&bytes[..end]).is_err(),
                "{} {end}",
                case.name
            );
        }
        for at in 0..bytes.len() {
            let original = bytes[at];
            for byte in [0, 1, 2, 0x80, 0xff] {
                bytes[at] = byte;
                match ActionBody::decode(&bytes) {
                    Ok(body) => assert_eq!(body.encode().unwrap(), bytes),
                    Err(KmsError::DeserializationError(_)) => {}
                    Err(error) => panic!("{} {at} {error}", case.name),
                }
            }
            bytes[at] = original;
        }
        bytes.push(0);
        assert!(ActionBody::decode(&bytes).is_err());
    }
}

#[test]
fn every_fixed_field_and_transfer_is_signed() {
    let transfer = body("transfer");
    assert_eq!(transfer.network, 0x0807060504030201);
    assert_eq!(transfer.price, (1 << 64) + 1);
    assert_eq!(transfer.priority, 2);
    let expected = L1Transfer {
        recipient: [1; 32],
        amount: (1 << 100) + 1,
    };
    assert_eq!(transfer.action, Action::Transfers(vec![expected]));
    let bytes = transfer.encode().unwrap();
    let original = transfer.tx_hash().unwrap();
    // Network, sender, nonce, price, priority, signer set, recipient and amount.
    for at in [1, 9, 41, 49, 65, 81, 87, 119] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        let other = ActionBody::decode(&changed).unwrap();
        assert_ne!(other.tx_hash().unwrap(), original, "offset {at}");
    }
    let mut tx = signed(transfer);
    tx.body.network ^= 1;
    assert!(matches!(tx.encode(), Err(KmsError::CryptoError(_))));
}

#[test]
fn transfer_bounds_and_discriminants_are_checked_before_hashing() {
    let mut tx = body("transfer");
    let valid = tx.encode().unwrap();
    for (at, value) in [(0, 0), (0, 2), (81, 3), (82, 2), (82, 3), (83, 0), (83, 17)] {
        let mut altered = valid.clone();
        altered[at] = value;
        assert!(ActionBody::decode(&altered).is_err());
    }
    let mut count = valid.clone();
    count[83..87].fill(255);
    assert!(ActionBody::decode(&count).is_err());
    let transfer = |amount| L1Transfer {
        recipient: [0; 32],
        amount,
    };
    for list in [
        vec![],
        vec![transfer(1); 17],
        vec![transfer(0)],
        vec![transfer(u128::MAX), transfer(1)],
    ] {
        tx.action = Action::Transfers(list);
        assert!(tx.encode().is_err());
        assert!(tx.tx_hash().is_err());
    }
    tx.action = Action::Alert(4);
    assert!(tx.encode().is_err());
    for role in [SignerSet::Both, SignerSet::Guardian] {
        tx.action = Action::Alert(0);
        tx.signer_set = role;
        assert!(tx.encode().is_err());
    }
}

#[test]
fn longest_body_and_signed_transaction_fit_the_public_limits() {
    let body = body("max_transfers");
    let bytes = body.encode().unwrap();
    assert_eq!(bytes.len(), L1_MAX_BODY_BYTES);
    assert_eq!(body.network, u64::MAX);
    let tx = signed(body);
    assert_eq!(tx.encode().unwrap().len(), L1_MAX_TRANSACTION_BYTES);
    let mut oversized = bytes;
    oversized.push(0);
    assert!(ActionBody::hash_encoded(&oversized).is_err());
    assert!(
        Transaction::encode_parts(&oversized, tx.owner.as_deref(), tx.guardian.as_deref()).is_err()
    );
}

#[test]
fn malformed_and_mismatched_signatures_are_refused() {
    for name in ["transfer", "max_transfers", "recover"] {
        let tx = signed(body(name));
        let valid = tx.encode().unwrap();
        let set = 1 + tx.body.encode().unwrap().len();
        for i in [0, 1, set, set + 1, valid.len() - 1] {
            let mut bytes = valid.clone();
            bytes[i] ^= 0xff;
            assert!(Transaction::decode(&bytes).is_err());
            assert!(Transaction::decode(&valid[..i]).is_err());
        }
        let mut extra = valid;
        extra.push(0);
        assert!(Transaction::decode(&extra).is_err());
        for owner in [true, false] {
            let mut wrong = tx.clone();
            let field = if owner {
                &mut wrong.owner
            } else {
                &mut wrong.guardian
            };
            if let Some(sig) = field {
                *sig.last_mut().unwrap() ^= 1;
                assert!(wrong.encode().is_err());
            }
            let mut missing = tx.clone();
            let slot = if owner {
                &mut missing.owner
            } else {
                &mut missing.guardian
            };
            *slot = if slot.is_some() { None } else { Some(vec![]) };
            assert!(missing.encode().is_err());
        }
    }
}

#[test]
fn mismatched_role_bytes_and_wrong_authorization_lengths_are_rejected() {
    let tx = signed(body("transfer"));
    let body = tx.body.encode().unwrap();
    let mut encoded = tx.encode().unwrap();
    let repeated_role = 1 + body.len();
    for other in [1, 2] {
        encoded[repeated_role] = other;
        assert!(Transaction::decode(&encoded).is_err());
    }
    let auth = tx.owner.as_deref().unwrap();
    for n in [0, 1, 33, auth.len() - 1] {
        assert!(Transaction::encode_parts(&body, Some(&auth[..n]), None).is_err());
    }
}

#[test]
fn each_role_is_framed_by_its_own_scheme() {
    use krusty_kms::L1Scheme;

    let mut tx = signed_with_guardian(body("mixed"), L1Scheme::SlhDsaSha2_128s);
    let body = tx.body.encode().unwrap();
    // Framing and signature verification are independent of account membership.
    // Exercise the short authorization both before and after the long one.
    for _ in 0..2 {
        let owner = tx.owner.as_deref().unwrap();
        let guardian = tx.guardian.as_deref().unwrap();
        assert_ne!(owner.len(), guardian.len());
        let bytes = Transaction::encode_parts(&body, Some(owner), Some(guardian)).unwrap();
        let start = body.len() + 2;
        let split = start + owner.len();
        assert_eq!(&bytes[start..split], owner);
        assert_eq!(&bytes[split..], guardian);
        assert_eq!(Transaction::decode(&bytes).unwrap(), tx);
        for cut in [split - 1, split, split + 1] {
            assert!(Transaction::decode(&bytes[..cut]).is_err());
        }
        for (offset, tag) in [(start, guardian[0]), (split, owner[0])] {
            let mut wrong = bytes.clone();
            wrong[offset] = tag;
            assert!(Transaction::decode(&wrong).is_err());
        }
        std::mem::swap(&mut tx.owner, &mut tx.guardian);
    }
}

#[test]
fn signing_requires_a_deliberate_choice_of_wire_format() {
    use blake2::Blake2s256;
    use krusty_kms::{l1_verify_tx, L1Action, L1ActionBody};

    let tx = signed(body("transfer"));
    let Action::Transfers(transfers) = tx.body.action.clone() else {
        panic!("expected the transfer fixture")
    };
    let policy = L1ActionBody {
        sender: tx.body.sender,
        nonce: tx.body.nonce,
        price: tx.body.price,
        priority: tx.body.priority,
        action: L1Action::Transfers {
            triplet: 0,
            transfers,
        },
        metadata: None,
    };
    let bytes = tx.body.encode().unwrap();
    let mut obsolete = bytes.clone();
    obsolete.insert(82, 0); // Previous public node's optional declaration marker.
    let auth = tx.owner.as_deref().unwrap();
    assert!(ActionBody::hash_encoded(&obsolete).is_err());
    assert!(ActionBody::hash_encoded(&policy.encode().unwrap()).is_err());
    assert!(L1ActionBody::decode(&bytes).is_err());
    let old_domain = Blake2s256::new()
        .chain_update(14_u32.to_le_bytes())
        .chain_update(b"SNPQ/ACTION/v0")
        .chain_update(bytes)
        .finalize();
    for other in [policy.tx_hash(tx.body.network).unwrap(), old_domain.into()] {
        assert!(!l1_verify_tx(auth, &other).unwrap());
    }
}
