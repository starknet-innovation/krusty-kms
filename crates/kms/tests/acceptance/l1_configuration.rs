use super::support::{body, signed, SCHEME};
use krusty_kms::l1_transaction::*;
use krusty_kms::L1Scheme;
use L1GuardianChange::{Clear, Set};
use L1RecoveryDelay::{After, Never};

const YEAR: u64 = 365 * 24 * 60 * 60;

fn rules() -> L1NetworkRules {
    L1NetworkRules {
        network: body("transfer").network,
        scheme: SCHEME,
        min_transfer_seconds: 180,
        max_transfer_seconds: 200,
        max_owner_seconds: 300,
        max_recovery_seconds: 3600,
        max_config_change_tip: 2,
        max_alert_tip: 2,
        alert_steps: 3,
        watchtowers: (10..=17).map(|v| [v; 32]).collect(),
    }
}

fn guarded() -> L1AccountDefinition {
    body("declared").declaration.unwrap().definition
}

fn change(name: &str) -> L1DefinitionChange {
    let L1Action::ChangeDefinition(change) = body(name).action else {
        panic!()
    };
    change
}

#[test]
fn complete_and_partial_configuration_codecs_use_the_ledger_bytes() {
    for name in ["minimal", "declared"] {
        let tx = body(name);
        let declaration = tx.declaration.as_ref().unwrap();
        let bytes = tx.encode().unwrap();
        let raw = declaration.encode();
        assert_eq!(&bytes[83..83 + raw.len()], raw);
        assert_eq!(declaration.address(), tx.sender);
        assert_eq!(L1AccountDeclaration::decode(&raw).unwrap(), *declaration);
        let def = &raw[..raw.len() - 32];
        assert_eq!(
            L1AccountDefinition::decode(def).unwrap(),
            declaration.definition
        );
        for end in 0..raw.len() {
            assert!(L1AccountDeclaration::decode(&raw[..end]).is_err());
            if end != def.len() {
                assert!(L1AccountDefinition::decode(&raw[..end]).is_err());
            }
        }
        assert!(L1AccountDeclaration::decode(&bytes[83..]).is_err());
    }
    for name in ["set", "clear", "recover", "cancel"] {
        let bytes = body(name).encode().unwrap();
        let encoded = &bytes[84..];
        assert_eq!(L1DefinitionChange::decode(encoded).unwrap(), change(name));
        assert_eq!(change(name).encode().unwrap(), encoded);
        for end in 0..encoded.len() {
            assert!(L1DefinitionChange::decode(&encoded[..end]).is_err());
        }
        assert!(L1DefinitionChange::decode(&[encoded, &[0]].concat()).is_err());
    }
    assert_eq!(change("cancel").encode().unwrap(), [0; 7]);
}

#[test]
fn definitions_reject_noncanonical_lists_and_unreachable_thresholds() {
    let build = |keys, threshold, watch| {
        L1AccountDefinition::new(keys, threshold, 0, 0, Never, watch, None)
    };
    let key = [1; 32];
    for bad in [
        vec![key; 2],
        vec![[2; 32], key],
        (0..9).map(|i| [i; 32]).collect(),
    ] {
        assert!(build(bad.clone(), 1, vec![]).is_err());
        assert!(build(vec![key], 1, bad.clone()).is_err());
        for update in [
            L1DefinitionChange {
                key_hashes: Some(bad.clone()),
                ..Default::default()
            },
            L1DefinitionChange {
                watchtowers: Some(bad),
                ..Default::default()
            },
        ] {
            assert!(update.encode().is_err());
            assert!(guarded().with_change(&update).is_err());
        }
    }
    assert!(build(vec![], 1, vec![]).is_err());
    for threshold in [0, 2, 9, 255] {
        assert!(build(vec![key], threshold, vec![]).is_err());
        let mut update = change("recover");
        update.threshold = Some(threshold);
        assert!(update.encode().is_err());
    }
    let two = build(vec![key, [2; 32]], 2, vec![]).unwrap();
    let shrink = L1DefinitionChange {
        key_hashes: Some(vec![key]),
        ..Default::default()
    };
    assert!(shrink.encode().is_ok());
    assert!(two.with_change(&shrink).is_err());
    assert_eq!(two.threshold(), 2);
    assert_eq!(two.key_hashes(), [key, [2; 32]]);
}

#[test]
fn applying_an_update_is_atomic_and_keeps_unspecified_fields() {
    let before = guarded();
    assert_eq!(before.with_change(&change("cancel")).unwrap(), before);
    let mut clear = L1DefinitionChange {
        guardian: Clear,
        ..Default::default()
    };
    assert!(before.with_change(&clear).is_err());
    clear.recovery_delay = Some(After(400));
    assert!(clear.encode().is_err());
    let after = before.with_change(&change("clear")).unwrap();
    assert_eq!(after.guardian(), None);
    assert_eq!(after.recovery_delay(), Never);
    assert_eq!(after.key_hashes(), before.key_hashes());
    assert_eq!(after.transfer_delay_seconds(), 180);
    assert_eq!(after.owner_delay_seconds(), 300);
    assert!(after.watchtowers().is_empty());
    assert_eq!(before.watchtowers().len(), 8);
    assert_eq!(before, guarded());
    let mut invalid = change("recover");
    invalid.transfer_delay_seconds = Some(301);
    assert!(before.with_change(&invalid).is_err());
    invalid.recovery_delay = Some(After(300));
    assert!(invalid.encode().is_err());
}

#[test]
fn delays_must_be_ordered_bounded_and_recoverable_only_with_a_guardian() {
    let build = |transfer, owner, recovery, guardian| {
        L1AccountDefinition::new(
            vec![[0; 32]],
            1,
            transfer,
            owner,
            recovery,
            vec![],
            guardian,
        )
    };
    let guardian = Some([3; 32]);
    assert!(build(1, 0, Never, None).is_err());
    assert!(build(1, 2, After(1), guardian).is_err());
    assert!(build(0, YEAR + 1, Never, None).is_err());
    assert!(build(0, YEAR, After(YEAR + 1), guardian).is_err());
    assert!(build(0, 0, After(0), None).is_err());
    assert!(build(YEAR, YEAR, After(YEAR), guardian).is_ok());
    let direct = L1AccountDefinition::initial([1; 32]);
    assert_eq!(direct.key_hashes(), [[1; 32]]);
    assert!(rules().check_definition([1; 32], &direct).is_ok());
    for (t, o, r) in [
        (179, 300, Never),
        (201, 300, Never),
        (180, 301, Never),
        (180, 300, After(3601)),
    ] {
        let bad = build(t, o, r, guardian).unwrap();
        assert!(rules().check_definition([1; 32], &bad).is_err());
    }
}

#[test]
fn account_and_network_checks_precede_signing() {
    let body = body("set");
    let sender = body.sender;
    let initial = L1AccountDefinition::initial(sender);
    let check = |rules: &L1NetworkRules| rules.check_body(&body, sender, Some(&initial));
    check(&rules()).unwrap();
    assert!(rules().check_body(&body, sender, None).is_err());
    assert!(rules().check_body(&body, [0; 32], Some(&initial)).is_err());
    for bad in [
        L1NetworkRules {
            network: 0,
            ..rules()
        },
        L1NetworkRules {
            min_transfer_seconds: 0,
            ..rules()
        },
        L1NetworkRules {
            max_transfer_seconds: 170,
            ..rules()
        },
        L1NetworkRules {
            max_owner_seconds: 190,
            ..rules()
        },
        L1NetworkRules {
            max_recovery_seconds: YEAR + 1,
            ..rules()
        },
        L1NetworkRules {
            max_config_change_tip: 1,
            ..rules()
        },
        L1NetworkRules {
            watchtowers: vec![],
            ..rules()
        },
        L1NetworkRules {
            watchtowers: vec![[11; 32], [10; 32]],
            ..rules()
        },
        L1NetworkRules {
            watchtowers: (0..65).map(|v| [v; 32]).collect(),
            ..rules()
        },
    ] {
        assert!(check(&bad).is_err());
    }
    let mut self_reference = change("set");
    self_reference.guardian = Set(sender);
    let bad = initial.with_change(&self_reference).unwrap();
    let mut tx = body.clone();
    tx.action = L1Action::ChangeDefinition(self_reference.clone());
    assert!(tx.encode().is_err());
    self_reference.guardian = Clear;
    self_reference.recovery_delay = Some(Never);
    self_reference.watchtowers = Some(vec![sender]);
    tx.action = L1Action::ChangeDefinition(self_reference);
    assert!(tx.encode().is_err());
    assert!(rules().check_definition(sender, &bad).is_err());
    assert!(rules().check_definition([10; 32], &guarded()).is_err());
}

#[test]
fn owner_and_guardian_must_sign_with_their_own_active_keys() {
    let mut body = body("declared");
    let sender = body.sender;
    let guardian = guarded().guardian().unwrap();
    let custody = L1AccountDefinition::initial(guardian);
    let owner = guarded();
    let rules = L1NetworkRules {
        network: body.network,
        ..rules()
    };
    let tx = signed(body.clone());
    let check = |account, guardian| rules.verify_transaction(&tx, sender, account, guardian);
    check(None, Some((guardian, &custody))).unwrap();
    assert!(check(Some(&owner), Some((guardian, &custody))).is_err());
    assert!(check(None, None).is_err());
    assert!(check(None, Some(([0; 32], &custody))).is_err());
    assert!(check(None, Some((guardian, &owner))).is_err());
    let mut wrong = rules.clone();
    wrong.scheme = L1Scheme::SlhDsaSha2_128f;
    assert!(wrong
        .verify_transaction(&tx, sender, None, Some((guardian, &custody)))
        .is_err());

    body.declaration = None;
    let mut rotated = signed(body.clone());
    rules
        .verify_transaction(&rotated, sender, Some(&owner), Some((guardian, &custody)))
        .unwrap();
    std::mem::swap(&mut rotated.owner, &mut rotated.guardian);
    // Both signatures are valid over this digest. The state determines their roles.
    assert!(rotated.encode().is_ok());
    assert!(rules
        .verify_transaction(&rotated, sender, Some(&owner), Some((guardian, &custody)))
        .is_err());
    body.signer_set = L1SignerSet::Owner;
    assert!(rules.check_body(&body, sender, Some(&owner)).is_err());
}

#[test]
fn enforce_recovery_and_alert_policies() {
    let mut recovery = body("recover");
    let sender = recovery.sender;
    let check =
        |tx: &L1ActionBody, def: &L1AccountDefinition| rules().check_body(tx, sender, Some(def));
    check(&recovery, &guarded()).unwrap();
    assert!(check(&recovery, &L1AccountDefinition::initial(sender)).is_err());
    let disabled = guarded()
        .with_change(&L1DefinitionChange {
            recovery_delay: Some(Never),
            ..Default::default()
        })
        .unwrap();
    assert!(check(&recovery, &disabled).is_err());
    recovery.action = L1Action::ChangeDefinition(change("clear"));
    assert!(recovery.encode().is_err());
    let initial = L1AccountDefinition::initial(sender);
    let mut alert = body("alert_3");
    assert!(check(&alert, &initial).is_err());
    let allowed = L1NetworkRules {
        watchtowers: vec![sender],
        ..rules()
    };
    allowed.check_body(&alert, sender, Some(&initial)).unwrap();
    assert!(allowed
        .check_body(&body("alert_0"), sender, Some(&initial))
        .is_err());
    let shorter = L1NetworkRules {
        alert_steps: 2,
        ..allowed.clone()
    };
    assert!(shorter.check_body(&alert, sender, Some(&initial)).is_err());
    alert.priority += 1;
    assert!(allowed.check_body(&alert, sender, Some(&initial)).is_err());
}
