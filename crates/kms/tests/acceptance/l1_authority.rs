use super::support::{body, guarded, rules, signed, signed_with_guardian, MNEMONIC, SCHEME};
use krusty_kms::l1_devnet::*;
use krusty_kms::L1Scheme;
use GuardianChange::Set;

#[test]
fn only_a_signing_role_has_to_meet_its_current_threshold() {
    let payment = signed(body("transfer"));
    let sender = payment.body.sender;
    let initial = AccountDefinition::initial(sender);
    rules()
        .verify_transaction(&payment, sender, &initial, None)
        .unwrap();

    let mut update = DefinitionChange {
        threshold: Some(2),
        ..Default::default()
    };
    let two = guarded().with_change(&update).unwrap();
    let owner = signed(body("cancel"));
    assert!(rules()
        .verify_transaction(&owner, sender, &two, None)
        .is_err());

    // Guardian-only recovery must still work when the owner cannot sign alone.
    let recovery = signed(body("recover"));
    let guardian = two.guardian().unwrap();
    let custody = AccountDefinition::initial(guardian);
    let check =
        |active| rules().verify_transaction(&recovery, sender, &two, Some((guardian, active)));
    check(&custody).unwrap();
    let mut keys = vec![guardian, [0; 32]];
    keys.sort();
    update.key_hashes = Some(keys);
    let two_guardians = custody.with_change(&update).unwrap();
    assert!(check(&two_guardians).is_err());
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
