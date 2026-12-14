use core::testing::get_unspent_gas;
use falcon_multisig::{IFalconMultisigDispatcher, IFalconMultisigDispatcherTrait};
use openzeppelin_interfaces::accounts::{
    IDeclarerDispatcher, IDeclarerDispatcherTrait, ISRC6Dispatcher, ISRC6DispatcherTrait,
};
use openzeppelin_interfaces::src9::{ISRC9_V2Dispatcher, ISRC9_V2DispatcherTrait, OutsideExecution};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global, start_cheat_signature_global, start_cheat_transaction_hash_global,
    start_cheat_transaction_version_global,
};
use starknet::ContractAddress;
use starknet::account::Call;

fn address() -> ContractAddress {
    0x12345.try_into().unwrap()
}

// Serialized by the falcon_multisig Rust example, using public test seeds.
#[derive(Drop, Serde)]
struct Fixtures {
    policy: Span<felt252>,
    two: Span<felt252>,
    three: Span<felt252>,
    outside: Span<felt252>,
    rotated: Span<felt252>,
    one: Span<felt252>,
}

fn vectors() -> Fixtures {
    let mut words = read_txt(@FileTrait::new("vectors.txt")).span();
    let data = Serde::deserialize(ref words).unwrap();
    assert(words.is_empty(), 'extra fixture data');
    data
}

fn deploy(threshold: u32, keys: Span<felt252>) -> ISRC6Dispatcher {
    let contract = *declare("FalconMultisig").unwrap().contract_class();
    let mut args = array![threshold.into(), keys.len().into()];
    args.append_span(keys);
    contract.deploy_at(@args, address()).unwrap();
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(1);
    ISRC6Dispatcher { contract_address: address() }
}

#[test]
fn three_of_five_invoke() {
    let data = vectors();
    let account = deploy(3, data.policy.slice(2, 145));
    start_cheat_signature_global(data.three);
    let before = get_unspent_gas();
    assert(account.__validate__(array![]) == starknet::VALIDATED, 'invoke');
    assert((before - get_unspent_gas()) < 100000000, 'validation gas');
}

#[test]
fn two_of_three_validation() {
    let data = vectors();
    let account = deploy(2, data.policy.slice(2, 87));
    start_cheat_signature_global(data.two);
    assert(account.__validate__(array![]) == starknet::VALIDATED, 'invoke');
    let declare = IDeclarerDispatcher { contract_address: address() };
    assert(declare.__validate_declare__(0) == starknet::VALIDATED, 'declare');
    let policy = IFalconMultisigDispatcher { contract_address: address() };
    assert(
        policy.__validate_deploy__(0, 0, 2, data.policy.slice(2, 87).into()) == starknet::VALIDATED,
        'deploy',
    );
}

#[test]
fn outside_execution_rotates_policy() {
    let data = vectors();
    let account = deploy(2, data.policy.slice(2, 87));
    let relay = ISRC9_V2Dispatcher { contract_address: address() };
    start_cheat_chain_id_global(42);
    start_cheat_block_timestamp_global(50);
    let operation = OutsideExecution {
        caller: 'ANY_CALLER'.try_into().unwrap(),
        nonce: 1,
        execute_after: 0,
        execute_before: 100,
        calls: array![
            Call { to: address(), selector: selector!("set_policy"), calldata: data.policy },
        ]
            .span(),
    };
    relay.execute_from_outside_v2(operation, data.outside);
    assert(!relay.is_valid_outside_execution_nonce(1), 'nonce');
    let policy = IFalconMultisigDispatcher { contract_address: address() };
    let (revision, threshold, keys) = policy.get_policy();
    assert(revision == 1 && threshold == 3 && keys.span() == data.policy.slice(2, 145), 'policy');
    assert(account.is_valid_signature(1, data.three.into()) == 0, 'old revision');
    assert(
        account.is_valid_signature(1, data.rotated.into()) == starknet::VALIDATED, 'new revision',
    );
}

#[test]
fn rejects_malformed_approvals() {
    let data = vectors();
    let account = deploy(2, data.policy.slice(2, 87));
    let sig = data.two;
    assert(account.is_valid_signature(1, sig.slice(0, 123).into()) == 0, 'short');
    assert(account.is_valid_signature(2, sig.into()) == 0, 'other message');
    for index in array![0, 1, 3, -1].span() {
        let mut bad: Array<felt252> = sig.slice(0, 63).into();
        bad.append(*index);
        bad.append_span(sig.slice(64, 60));
        assert(account.is_valid_signature(1, bad) == 0, 'wrong signer');
    }
}

#[test]
#[should_panic(expected: 'account only')]
fn only_account_can_change_policy() {
    let keys = vectors().policy.slice(2, 87);
    deploy(2, keys);
    IFalconMultisigDispatcher { contract_address: address() }.set_policy(1, keys.into());
}

#[test]
#[should_panic(expected: 'protocol only')]
fn no_external_execution() {
    deploy(2, vectors().policy.slice(2, 87)).__execute__(array![]);
}

#[test]
#[should_panic(expected: 'invalid quorum')]
fn no_partial_invoke() {
    let data = vectors();
    let account = deploy(2, data.policy.slice(2, 87));
    start_cheat_signature_global(data.two.slice(0, 63));
    account.__validate__(array![]);
}

#[test]
#[should_panic(expected: 'isolated policy call only')]
fn no_batched_policy_changes() {
    let data = vectors();
    let account = deploy(2, data.policy.slice(2, 87));
    let call = Call { to: address(), selector: selector!("set_policy"), calldata: data.policy };
    account.__validate__(array![call, call]);
}

#[test]
fn one_of_five_query() {
    let data = vectors();
    let account = deploy(1, data.policy.slice(2, 145));
    start_cheat_transaction_version_global(0x100000000000000000000000000000003);
    start_cheat_signature_global(data.one);
    assert(account.__validate__(array![]) == starknet::VALIDATED, 'one of five');
}

#[test]
#[should_panic(expected: 'v3 only')]
fn no_legacy_versions() {
    let data = vectors();
    let account = deploy(2, data.policy.slice(2, 87));
    start_cheat_transaction_version_global(0);
    start_cheat_signature_global(data.two);
    account.__validate__(array![]);
}

#[test]
fn rejects_duplicate_keys_and_invalid_threshold() {
    let contract = *declare("FalconMultisig").unwrap().contract_class();
    let key = vectors().policy.slice(2, 29);
    let mut args = array![2, 58];
    args.append_span(key);
    args.append_span(key);
    assert(contract.deploy(@args).is_err(), 'duplicate owners');
    let mut invalid = array![2, 29];
    invalid.append_span(key);
    assert(contract.deploy(@invalid).is_err(), 'impossible threshold');
}
