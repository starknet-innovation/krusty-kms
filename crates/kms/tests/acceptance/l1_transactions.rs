use super::support::{body, signed, vectors};
use krusty_kms::l1_transaction::*;
use krusty_kms_common::KmsError;
use sha2::{Digest, Sha256};

#[test]
fn actions_and_signatures_match_public_ledger_core() {
    for case in vectors() {
        let bytes = hex::decode(case.body).unwrap();
        let action = L1ActionBody::decode(&bytes).unwrap();
        assert_eq!(action.encode().unwrap(), bytes, "{}", case.name);
        assert_eq!(hex::encode(action.tx_hash().unwrap()), case.hash);
        let declaration = action.declaration.as_ref();
        assert_eq!(declaration.map(|d| hex::encode(d.address())), case.address);
        assert_eq!(
            declaration.map(|d| hex::encode(d.definition.encode())),
            case.definition
        );
        let tx = signed(action);
        let encoded = tx.encode().unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&encoded)),
            case.signed_sha256,
            "{}",
            case.name
        );
        assert_eq!(L1Transaction::decode(&encoded).unwrap(), tx);
    }
}

#[test]
fn every_truncation_fails_and_only_canonical_bytes_round_trip() {
    for case in vectors() {
        let mut bytes = hex::decode(case.body).unwrap();
        for end in 0..bytes.len() {
            assert!(
                L1ActionBody::decode(&bytes[..end]).is_err(),
                "{} {end}",
                case.name
            );
        }
        for at in 0..bytes.len() {
            let original = bytes[at];
            for byte in [0, 1, 2, 0x80, 0xff] {
                bytes[at] = byte;
                match L1ActionBody::decode(&bytes) {
                    Ok(body) => assert_eq!(body.encode().unwrap(), bytes),
                    Err(KmsError::DeserializationError(_)) => {}
                    Err(error) => panic!("{} {at} {error}", case.name),
                }
            }
            bytes[at] = original;
        }
        bytes.push(0);
        assert!(L1ActionBody::decode(&bytes).is_err());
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
    assert_eq!(transfer.action, L1Action::Transfers(vec![expected]));
    let bytes = transfer.encode().unwrap();
    let original = transfer.tx_hash().unwrap();
    // Network, sender, nonce, price, priority, signer set, recipient and amount.
    for at in [1, 9, 41, 49, 65, 81, 88, 120] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        let other = L1ActionBody::decode(&changed).unwrap();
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
    for (at, value) in [(0, 0), (0, 2), (81, 3), (82, 2), (83, 3), (84, 0), (84, 17)] {
        let mut altered = valid.clone();
        altered[at] = value;
        assert!(L1ActionBody::decode(&altered).is_err());
    }
    let mut count = valid.clone();
    count[84..88].fill(255);
    assert!(L1ActionBody::decode(&count).is_err());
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
        tx.action = L1Action::Transfers(list);
        assert!(tx.encode().is_err());
        assert!(tx.tx_hash().is_err());
    }
    tx.action = L1Action::Alert(4);
    assert!(tx.encode().is_err());
    for role in [L1SignerSet::Both, L1SignerSet::Guardian] {
        tx.action = L1Action::Alert(0);
        tx.signer_set = role;
        assert!(tx.encode().is_err());
    }
}

#[test]
fn declaration_binds_nonce_sender_and_owner() {
    let mut declared = body("declared");
    assert_eq!(declared.encode().unwrap().len(), L1_MAX_BODY_BYTES);
    let mut wrong = declared.clone();
    wrong.nonce = 1;
    assert!(wrong.encode().is_err());
    wrong.nonce = 0;
    wrong.declaration.as_mut().unwrap().salt[0] ^= 1;
    assert!(wrong.tx_hash().is_err());
    let mut tx = signed(declared.clone());
    assert_eq!(tx.encode().unwrap().len(), L1_MAX_TRANSACTION_BYTES);
    std::mem::swap(&mut tx.owner, &mut tx.guardian);
    assert!(tx.encode().is_err());
    declared.signer_set = L1SignerSet::Guardian;
    declared.action = L1Action::ChangeDefinition(Default::default());
    assert!(declared.encode().is_err());
}

#[test]
fn malformed_and_mismatched_signatures_are_refused() {
    for name in ["transfer", "declared", "recover"] {
        let tx = signed(body(name));
        let valid = tx.encode().unwrap();
        let set = 1 + tx.body.encode().unwrap().len();
        for i in [0, 1, set, set + 1, valid.len() - 1] {
            let mut bytes = valid.clone();
            bytes[i] ^= 0xff;
            assert!(L1Transaction::decode(&bytes).is_err());
            assert!(L1Transaction::decode(&valid[..i]).is_err());
        }
        let mut extra = valid;
        extra.push(0);
        assert!(L1Transaction::decode(&extra).is_err());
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
fn two_valid_signatures_must_use_one_network_scheme() {
    use super::support::MNEMONIC;
    use krusty_kms::{l1_authorize_tx, l1_verify_tx, L1Scheme};

    let mut tx = signed(body("declared"));
    let hash = tx.body.tx_hash().unwrap();
    let other = l1_authorize_tx(MNEMONIC, None, L1Scheme::SlhDsaSha2_128f, 1, &hash).unwrap();
    assert!(l1_verify_tx(&other, &hash).unwrap());
    let mut bytes = tx.encode().unwrap();
    // Both 128f authorizations have the same length, including the tag.
    let start = bytes.len() - other.len();
    bytes[start..].copy_from_slice(&other);
    tx.guardian = Some(other);
    assert!(matches!(tx.encode(), Err(KmsError::SerializationError(_))));
    assert!(matches!(
        L1Transaction::decode(&bytes),
        Err(KmsError::DeserializationError(_))
    ));
}
