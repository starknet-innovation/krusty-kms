use super::support::{body, definitions, signed, signed_with_guardian, MNEMONIC, SCHEME};
use krusty_kms::l1_devnet::*;
use krusty_kms::L1Scheme;
use GuardianChange::{Clear, Set};
use RecoveryDelay::{After, Never};

const YEAR: u64 = 365 * 24 * 60 * 60;

fn rules() -> NetworkRules {
    NetworkRules {
        network: body("transfer").network,
        schemes: vec![SCHEME],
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

fn guarded() -> AccountDefinition {
    let [_, maximal] = definitions();
    assert_eq!(maximal.name, "maximal");
    AccountDefinition::decode(&hex::decode(maximal.encoded).unwrap()).unwrap()
}

fn change(name: &str) -> DefinitionChange {
    let Action::ChangeDefinition(change) = body(name).action else {
        panic!()
    };
    change
}

#[test]
fn complete_and_partial_configuration_codecs_use_the_ledger_bytes() {
    for vector in definitions() {
        let raw = hex::decode(vector.encoded).unwrap();
        let def = AccountDefinition::decode(&raw).unwrap();
        assert_eq!(def.encode(), raw);
        if vector.name == "minimal" {
            assert_eq!(def, AccountDefinition::initial(body("transfer").sender));
        } else {
            assert_eq!(raw.len(), L1_MAX_DEFINITION_BYTES);
        }
        for end in 0..raw.len() {
            assert!(AccountDefinition::decode(&raw[..end]).is_err());
        }
        assert!(AccountDefinition::decode(&[raw.as_slice(), &[0]].concat()).is_err());
    }
    for name in ["set", "clear", "recover", "cancel"] {
        let bytes = body(name).encode().unwrap();
        let encoded = &bytes[83..];
        assert_eq!(DefinitionChange::decode(encoded).unwrap(), change(name));
        assert_eq!(change(name).encode().unwrap(), encoded);
        for end in 0..encoded.len() {
            assert!(DefinitionChange::decode(&encoded[..end]).is_err());
        }
        assert!(DefinitionChange::decode(&[encoded, &[0]].concat()).is_err());
    }
    assert_eq!(change("cancel").encode().unwrap(), [0; 7]);
}

#[test]
fn definitions_reject_noncanonical_lists_and_unreachable_thresholds() {
    let build =
        |keys, threshold, watch| AccountDefinition::new(keys, threshold, 0, 0, Never, watch, None);
    let key = [1; 32];
    for bad in [
        vec![key; 2],
        vec![[2; 32], key],
        (0..9).map(|i| [i; 32]).collect(),
    ] {
        assert!(build(bad.clone(), 1, vec![]).is_err());
        assert!(build(vec![key], 1, bad.clone()).is_err());
        for update in [
            DefinitionChange {
                key_hashes: Some(bad.clone()),
                ..Default::default()
            },
            DefinitionChange {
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
    let shrink = DefinitionChange {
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
    let mut clear = DefinitionChange {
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
        AccountDefinition::new(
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
    let direct = AccountDefinition::initial([1; 32]);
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
    let initial = AccountDefinition::initial(sender);
    let check = |rules: &NetworkRules| rules.check_body(&body, sender, &initial);
    check(&rules()).unwrap();
    assert!(rules().check_body(&body, [0; 32], &initial).is_err());
    for bad in [
        NetworkRules {
            network: 0,
            ..rules()
        },
        NetworkRules {
            min_transfer_seconds: 0,
            ..rules()
        },
        NetworkRules {
            max_transfer_seconds: 170,
            ..rules()
        },
        NetworkRules {
            max_owner_seconds: 190,
            ..rules()
        },
        NetworkRules {
            max_recovery_seconds: YEAR + 1,
            ..rules()
        },
        NetworkRules {
            max_config_change_tip: 1,
            ..rules()
        },
        NetworkRules {
            watchtowers: vec![],
            ..rules()
        },
        NetworkRules {
            watchtowers: vec![[11; 32], [10; 32]],
            ..rules()
        },
        NetworkRules {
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
    tx.action = Action::ChangeDefinition(self_reference.clone());
    assert!(tx.encode().is_err());
    self_reference.guardian = Clear;
    self_reference.recovery_delay = Some(Never);
    self_reference.watchtowers = Some(vec![sender]);
    tx.action = Action::ChangeDefinition(self_reference);
    assert!(tx.encode().is_err());
    assert!(rules().check_definition(sender, &bad).is_err());
    assert!(rules().check_definition([10; 32], &guarded()).is_err());
}

#[test]
fn owner_and_guardian_must_sign_with_their_own_active_keys() {
    let mut body = body("max_transfers");
    let sender = body.sender;
    let guardian = guarded().guardian().unwrap();
    let custody = AccountDefinition::initial(guardian);
    let owner = guarded();
    let rules = NetworkRules {
        network: body.network,
        ..rules()
    };
    let tx = signed(body.clone());
    let check = |account, guardian| rules.verify_transaction(&tx, sender, account, guardian);
    check(&owner, Some((guardian, &custody))).unwrap();
    assert!(check(&custody, Some((guardian, &custody))).is_err());
    assert!(check(&owner, None).is_err());
    assert!(check(&owner, Some(([0; 32], &custody))).is_err());
    assert!(check(&owner, Some((guardian, &owner))).is_err());

    let mut swapped = tx;
    std::mem::swap(&mut swapped.owner, &mut swapped.guardian);
    // Both signatures are valid over this digest. The state determines their roles.
    assert!(swapped.encode().is_ok());
    assert!(rules
        .verify_transaction(&swapped, sender, &owner, Some((guardian, &custody)))
        .is_err());
    body.signer_set = SignerSet::Owner;
    assert!(rules.check_body(&body, sender, &owner).is_err());
}

#[test]
fn a_mixed_pair_requires_two_allowed_schemes_and_the_right_keys() {
    use krusty_kms::{l1_address, l1_public_key};
    let other = L1Scheme::SlhDsaSha2_128f;
    let key = l1_public_key(MNEMONIC, None, other, 1).unwrap();
    let guardian = l1_address(other, &key);
    let custody = AccountDefinition::initial(guardian);
    let tx = signed_with_guardian(body("mixed"), other);
    let sender = tx.body.sender;
    let owner = guarded()
        .with_change(&DefinitionChange {
            guardian: Set(guardian),
            ..Default::default()
        })
        .unwrap();
    let check = |schemes| {
        NetworkRules { schemes, ..rules() }.verify_transaction(
            &tx,
            sender,
            &owner,
            Some((guardian, &custody)),
        )
    };
    check(vec![other, SCHEME]).unwrap();
    check(vec![SCHEME, other]).unwrap();
    for denied in [
        vec![],
        vec![other],
        vec![SCHEME],
        vec![SCHEME, other, SCHEME],
        vec![other; 5],
    ] {
        assert!(check(denied).is_err());
    }
}

#[test]
fn enforce_recovery_and_alert_policies() {
    let mut recovery = body("recover");
    let sender = recovery.sender;
    let check = |tx: &ActionBody, def: &AccountDefinition| rules().check_body(tx, sender, def);
    check(&recovery, &guarded()).unwrap();
    assert!(check(&recovery, &AccountDefinition::initial(sender)).is_err());
    let disabled = guarded()
        .with_change(&DefinitionChange {
            recovery_delay: Some(Never),
            ..Default::default()
        })
        .unwrap();
    assert!(check(&recovery, &disabled).is_err());
    recovery.action = Action::ChangeDefinition(change("clear"));
    assert!(recovery.encode().is_err());
    let initial = AccountDefinition::initial(sender);
    let mut alert = body("alert_3");
    assert!(check(&alert, &initial).is_err());
    let allowed = NetworkRules {
        watchtowers: vec![sender],
        ..rules()
    };
    allowed.check_body(&alert, sender, &initial).unwrap();
    assert!(allowed
        .check_body(&body("alert_0"), sender, &initial)
        .is_err());
    let shorter = NetworkRules {
        alert_steps: 2,
        ..allowed.clone()
    };
    assert!(shorter.check_body(&alert, sender, &initial).is_err());
    alert.priority += 1;
    assert!(allowed.check_body(&alert, sender, &initial).is_err());
}
