//! Signed Starknet L1 transaction checks. The authorizations are made by
//! `l1_account` at the two 128f schemes, whose signing is the faster.

use super::super::*;
use crate::l1_account::{l1_authorize_tx_from_seed, L1Scheme};
use sha2::{Digest as _, Sha256};

const OWNER: (L1Scheme, [u8; 64]) = (L1Scheme::SlhDsaSha2_128f, [0x11; 64]);
const GUARDIAN: (L1Scheme, [u8; 64]) = (L1Scheme::SlhBlake2s128f, [0x22; 64]);

fn body(signer_set: L1SignerSet) -> L1ActionBody {
    L1ActionBody {
        network: 1,
        sender: [0xaa; 32],
        nonce: 7,
        price: 2_000_000_000,
        priority: 1_000_000_000,
        signer_set,
        action: L1Action::ChangeDefinition(L1DefinitionChange {
            threshold: Some(1),
            ..Default::default()
        }),
    }
}

fn authorization(signer: (L1Scheme, [u8; 64]), body: &L1ActionBody) -> Option<Vec<u8>> {
    let (scheme, seed) = signer;
    Some(l1_authorize_tx_from_seed(&seed, scheme, 0, &body.tx_hash().unwrap()).unwrap())
}

fn signed(signer_set: L1SignerSet) -> L1Transaction {
    let body = body(signer_set);
    let owner = (signer_set != L1SignerSet::Guardian).then(|| authorization(OWNER, &body));
    let guardian = (signer_set != L1SignerSet::Owner).then(|| authorization(GUARDIAN, &body));
    L1Transaction {
        owner: owner.flatten(),
        guardian: guardian.flatten(),
        body,
    }
}

#[test]
fn a_transaction_of_each_signer_set_is_laid_out_and_decodes() {
    let pinned = [
        (
            L1SignerSet::Owner,
            0,
            "49ac6bda04d7106d5342b9f82743a020275d7b139441920f61976c3fb2bdf984",
        ),
        (
            L1SignerSet::Both,
            1,
            "7db4642ac7db6431076cbb96242bfa886631c1cdc7353a41b3e950a9855347ae",
        ),
        (
            L1SignerSet::Guardian,
            2,
            "0e2d9a346b54ec467f0962de41ef1b259d76e49e193a42b5735e08a751670738",
        ),
    ];
    for (signer_set, byte, sha256) in pinned {
        let transaction = signed(signer_set);
        let bytes = transaction.encode().unwrap();
        let mut expected = vec![0];
        expected.extend_from_slice(&transaction.body.encode().unwrap());
        expected.push(byte);
        expected.extend(transaction.owner.iter().flatten());
        expected.extend(transaction.guardian.iter().flatten());
        assert_eq!(bytes, expected);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            sha256,
            "{signer_set:?}"
        );
        assert_eq!(L1Transaction::decode(&bytes).unwrap(), transaction);
    }
}

#[test]
fn authorizations_that_are_not_the_signer_sets_are_refused() {
    let both = signed(L1SignerSet::Both);
    let wrong = [
        L1Transaction {
            owner: None,
            ..both.clone()
        },
        L1Transaction {
            guardian: None,
            ..both.clone()
        },
        L1Transaction {
            owner: None,
            guardian: None,
            ..both.clone()
        },
        L1Transaction {
            guardian: both.guardian.clone(),
            ..signed(L1SignerSet::Owner)
        },
        L1Transaction {
            owner: both.owner.clone(),
            ..signed(L1SignerSet::Guardian)
        },
    ];
    for transaction in wrong {
        let error = transaction.encode().unwrap_err();
        assert!(matches!(error, KmsError::SerializationError(_)), "{error}");
    }
}

#[test]
fn an_authorization_of_another_body_is_refused() {
    let mut transaction = signed(L1SignerSet::Owner);
    transaction.body.nonce += 1;
    let error = transaction.encode().unwrap_err();
    assert!(matches!(error, KmsError::CryptoError(_)), "{error}");

    // The owner's authorization in the guardian's place verifies: whose key
    // it is, is the network's to judge.
    let mut swapped = signed(L1SignerSet::Both);
    core::mem::swap(&mut swapped.owner, &mut swapped.guardian);
    L1Transaction::decode(&swapped.encode().unwrap()).unwrap();

    let mut truncated = signed(L1SignerSet::Owner);
    truncated.owner.as_mut().unwrap().pop();
    let error = truncated.encode().unwrap_err();
    assert!(matches!(error, KmsError::CryptoError(_)), "{error}");

    let mut unknown = signed(L1SignerSet::Owner);
    unknown.owner.as_mut().unwrap()[0] = 9;
    let error = unknown.encode().unwrap_err();
    assert!(
        matches!(error, KmsError::InvalidDerivationPath(_)),
        "{error}"
    );

    let mut invalid_body = signed(L1SignerSet::Owner);
    invalid_body.body.action = L1Action::Alert(4);
    let error = invalid_body.encode().unwrap_err();
    assert!(matches!(error, KmsError::SerializationError(_)), "{error}");
}

#[test]
fn malformed_transactions_do_not_decode() {
    let transaction = signed(L1SignerSet::Owner);
    let valid = transaction.encode().unwrap();
    let body_end = 1 + transaction.body.encode().unwrap().len();
    let with = |at: usize, byte: u8| {
        let mut bytes = valid.clone();
        bytes[at] = byte;
        bytes
    };
    let mut trailing = valid.clone();
    trailing.push(0);
    let malformed = [
        (vec![], "end early"),
        (with(0, 1), "kind byte 1"),
        (with(1, 2), "version 2"),
        (with(body_end, 3), "signer set byte 3"),
        (with(body_end, 1), "not of the body's signer set"),
        (valid[..valid.len() - 1].to_vec(), "end early"),
        (valid[..body_end].to_vec(), "end early"),
        (valid[..=body_end].to_vec(), "end early"),
        (trailing, "bytes after the transaction"),
        (with(body_end + 1, 9), "authorization scheme tag 9"),
        (with(body_end - 1, 4), "guardian change byte 4"),
    ];
    for (bytes, why) in malformed {
        let error = L1Transaction::decode(&bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
    // A body the signature is not of, and a signature that is not the key's.
    for at in [10, valid.len() - 1] {
        let error = L1Transaction::decode(&with(at, valid[at] ^ 1)).unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
    }
}

/// Each authorization of each signer set is verified, when a transaction is
/// encoded and when it is decoded: a wrong last byte in any one is refused.
#[test]
fn a_corrupted_authorization_in_any_position_is_refused() {
    let positions = [
        (L1SignerSet::Owner, true),
        (L1SignerSet::Guardian, false),
        (L1SignerSet::Both, true),
        (L1SignerSet::Both, false),
    ];
    for (signer_set, corrupt_owner) in positions {
        let valid = signed(signer_set);
        let mut corrupted = valid.clone();
        let authorization = match corrupt_owner {
            true => corrupted.owner.as_mut().unwrap(),
            false => corrupted.guardian.as_mut().unwrap(),
        };
        *authorization.last_mut().unwrap() ^= 1;
        let error = corrupted.encode().unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");

        // The same bytes, as a node would receive them.
        let mut bytes = valid.encode().unwrap();
        let end = match (signer_set, corrupt_owner) {
            (L1SignerSet::Both, true) => bytes.len() - valid.guardian.unwrap().len(),
            _ => bytes.len(),
        };
        bytes[end - 1] ^= 1;
        let error = L1Transaction::decode(&bytes).unwrap_err();
        assert!(matches!(error, KmsError::CryptoError(_)), "{error}");
    }
}

/// A body that breaks a rule is refused as malformed bytes, before any
/// authorization is read.
#[test]
fn a_transaction_whose_body_breaks_a_rule_does_not_decode() {
    let mut body = body(L1SignerSet::Owner);
    body.action = L1Action::ChangeDefinition(L1DefinitionChange {
        transfer_delay_seconds: Some(1),
        ..Default::default()
    });
    // The body's signer set is its byte 81: the guardian alone may not sign
    // a change that names a delay.
    let mut bytes = vec![0];
    bytes.extend_from_slice(&body.encode().unwrap());
    bytes[1 + 81] = 2;
    bytes.push(2);
    let error = L1Transaction::decode(&bytes).unwrap_err();
    assert!(
        matches!(error, KmsError::DeserializationError(_)),
        "{error}"
    );
    assert!(error.to_string().contains("a recovery changes only"));
}
