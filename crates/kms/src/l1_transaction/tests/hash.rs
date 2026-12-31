//! What the hash commits to.

use super::*;

fn hash(body: &L1TransactionBody) -> [u8; 32] {
    body.tx_hash(L1ChainId::DEVNET).unwrap()
}

#[test]
fn the_hash_commits_to_the_chain_and_every_field_of_a_transfer() {
    let base = one_transfer();
    for other in [L1ChainId::TESTNET, L1ChainId::MAINNET] {
        assert_ne!(base.tx_hash(other).unwrap(), hash(&base));
    }

    let mut changed = vec![base.clone(); 8];
    changed[0].sender = address(0xab);
    changed[1].nonce = 8;
    changed[2].price = 2_000_000_001;
    changed[3].action = alert(0).action;
    changed[4].metadata = Some([0; 32]);
    changed[5].metadata = Some([1; 32]);
    for (at, edit) in [(6, 0), (7, 1)] {
        // The network has one token, so its ID cannot be changed here.
        let L1Action::Transfers {
            triplet,
            token_id: L1TokenId::Strk,
            transfers,
        } = &mut changed[at].action
        else {
            unreachable!()
        };
        if edit == 0 {
            *triplet = 1;
        } else {
            transfers[0].amount += 1;
        }
    }
    let mut recipient = base.clone();
    let L1Action::Transfers { transfers, .. } = &mut recipient.action else {
        unreachable!()
    };
    transfers[0].recipient = address(2);
    changed.push(recipient);

    assert_ne!(hash(&changed[4]), hash(&changed[5]));
    for other in changed {
        assert_ne!(hash(&other), hash(&base), "{other:?}");
    }
}

#[test]
fn the_hash_commits_to_every_field_of_a_policy_and_to_the_alert_level() {
    let base = change(0, full_policy());
    let edits: Vec<fn(&mut L1AccountPolicy)> = vec![
        |p| p.keys[11].first.bytes[31] ^= 1,
        |p| p.keys[11].first.scheme = L1Scheme::SlhDsaSha2_128f,
        |p| p.keys[0].second = None,
        |p| {
            p.keys[0].second = Some(L1PublicKey {
                scheme: L1Scheme::SlhBlake2s128f,
                bytes: [0x41; 32],
            })
        },
        |p| p.keys[0].first.bytes[0] = 0,
        |p| p.transfer_triplets[5].guardian_required = true,
        |p| p.transfer_triplets[5].owner_threshold = 3,
        |p| p.transfer_triplets[5].delay = L1Delay::OneDay,
        |p| p.transfer_triplets.swap(0, 1),
        |p| p.change_config_triplets[5].delay = L1Delay::FourDays,
        |p| p.change_config_triplets.swap(0, 1),
        |p| p.guardian = Some([0x21; 32]),
        |p| p.watchers[5] = [0x16; 32],
        |p| {
            p.watchers.pop();
        },
        |p| p.threshold_as_guardian = Some(5),
        |p| p.threshold_as_guardian = None,
        |p| p.threshold_as_watcher = Some(11),
        |p| p.threshold_as_watcher = None,
        |p| p.delayed_fee_cap -= 1,
    ];
    let mut hashes = vec![hash(&base), hash(&change(1, full_policy()))];
    for edit in edits {
        let mut policy = full_policy();
        edit(&mut policy);
        hashes.push(hash(&change(0, policy)));
    }
    // A transfer triplet and a policy change triplet are not the same field.
    let mut moved = full_policy();
    core::mem::swap(
        &mut moved.transfer_triplets,
        &mut moved.change_config_triplets,
    );
    moved
        .transfer_triplets
        .retain(|row| row.delay.is_transfer_delay());
    hashes.push(hash(&change(0, moved)));
    for level in [0, 3, 4, 9] {
        hashes.push(hash(&alert(level)));
    }
    let distinct: std::collections::BTreeSet<_> = hashes.iter().collect();
    assert_eq!(distinct.len(), hashes.len());
}

#[test]
fn chain_ids_are_names_of_the_alphabet_up_to_32_characters() {
    let known = [
        ("SNL1_MAINNET", L1ChainId::MAINNET),
        ("SNL1_TESTNET", L1ChainId::TESTNET),
        ("SNL1_DEVNET", L1ChainId::DEVNET),
    ];
    for (name, chain_id) in known {
        assert_eq!(name.parse::<L1ChainId>().unwrap(), chain_id);
        assert_eq!(format!("{chain_id:?}"), format!("L1ChainId({name})"));
    }
    let longest = "Z".repeat(32);
    for name in ["A", "0", "_", "AZ09_", &longest] {
        let chain_id: L1ChainId = name.parse().unwrap();
        assert_eq!(
            (chain_id.as_str(), chain_id.to_string()),
            (name, name.to_string())
        );
    }
    let too_long = "Z".repeat(33);
    let refused = [
        "",
        "snl1_testnet",
        " SNL1_DEVNET",
        "SNL1_DEVNET\n",
        "SNL1-DEVNET",
        "SNL1_DEVNET\0",
        "SNL1\0DEVNET",
        "\0",
        "@",
        "[",
        "/",
        ":",
        "\u{c9}",
        &too_long,
    ];
    for name in refused {
        let error = name.parse::<L1ChainId>().unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{name:?}"
        );
    }
}
