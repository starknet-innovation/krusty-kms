use starknet::account::Call;

#[starknet::interface]
pub trait IFalconMultisig<T> {
    fn get_policy(self: @T) -> (u64, u32, Array<felt252>);
    fn set_policy(ref self: T, threshold: u32, keys: Array<felt252>);
    fn __validate_deploy__(
        self: @T,
        class_hash: felt252,
        contract_address_salt: felt252,
        threshold: u32,
        keys: Array<felt252>,
    ) -> felt252;
}

#[starknet::contract(account)]
pub mod FalconMultisig {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use openzeppelin_account::Falcon512ShakeVerifier;
    use openzeppelin_account::extensions::SRC9Component;
    use openzeppelin_account::falcon_512::verifier_impls::{PUBLIC_KEY_FELTS, SIGNATURE_FELTS};
    use openzeppelin_interfaces::accounts::{IDeclarer, ISRC6, ISRC6_ID};
    use openzeppelin_interfaces::src9::{ISRC9_V2, OutsideExecution};
    use openzeppelin_introspection::src5::SRC5Component;
    use openzeppelin_utils::execution::execute_calls;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{get_caller_address, get_contract_address, get_tx_info};
    use super::{Call, IFalconMultisig};

    component!(path: SRC5Component, storage: src5, event: SRC5Event);
    component!(path: SRC9Component, storage: src9, event: SRC9Event);
    #[abi(embed_v0)]
    impl SRC5Impl = SRC5Component::SRC5Impl<ContractState>;
    impl SRC5Internal = SRC5Component::InternalImpl<ContractState>;
    impl Outside = SRC9Component::OutsideExecutionV2Impl<ContractState>;
    impl OutsideInternal = SRC9Component::InternalImpl<ContractState>;

    #[storage]
    struct Storage {
        threshold: u32,
        count: u32,
        keys: Map<u32, felt252>,
        revision: u64,
        commitment: felt252,
        #[substorage(v0)]
        src5: SRC5Component::Storage,
        #[substorage(v0)]
        src9: SRC9Component::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        PolicyChanged: PolicyChanged,
        #[flat]
        SRC5Event: SRC5Component::Event,
        #[flat]
        SRC9Event: SRC9Component::Event,
    }

    #[derive(Drop, starknet::Event)]
    struct PolicyChanged {
        revision: u64,
        threshold: u32,
        commitment: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, threshold: u32, keys: Array<felt252>) {
        self.src5.register_interface(ISRC6_ID);
        self.src9.initializer();
        install(ref self, threshold, keys.span());
    }

    // One atomic replacement handles adding, removing, rotating and changing quorum.
    fn install(ref self: ContractState, threshold: u32, keys: Span<felt252>) {
        let count = keys.len() / PUBLIC_KEY_FELTS;
        assert(count <= 8 && keys.len() == count * PUBLIC_KEY_FELTS, 'bad keys length');
        assert(threshold > 0 && threshold <= 3 && threshold <= count, 'bad threshold');
        let mut seen = array![];
        for i in 0..count {
            let key = keys.slice(i * PUBLIC_KEY_FELTS, PUBLIC_KEY_FELTS);
            assert(Falcon512ShakeVerifier::is_valid_public_key(key), 'bad key');
            let id = poseidon_hash_span(key);
            for prior in seen.span() {
                assert(*prior != id, 'duplicate owner');
            }
            seen.append(id);
        }
        let mut data = array![threshold.into(), keys.len().into()];
        data.append_span(keys);
        let commitment = poseidon_hash_span(data.span());
        for i in 0..keys.len() {
            self.keys.write(i, *keys.at(i));
        }
        // Only indices below count are reachable, including after shrinking.
        self.count.write(count);
        self.threshold.write(threshold);
        self.commitment.write(commitment);
        self.emit(PolicyChanged { revision: self.revision.read(), threshold, commitment });
    }

    fn read_words(self: @ContractState, start: u32, len: u32) -> Array<felt252> {
        let mut words = array![];
        for i in 0..len {
            words.append(self.keys.read(start + i));
        }
        words
    }

    fn verify(self: @ContractState, hash: felt252, signature: Span<felt252>) -> bool {
        let threshold = self.threshold.read();
        let width = 1 + SIGNATURE_FELTS;
        if threshold == 0 || signature.len() != 2
            + width * threshold || *signature.at(0) != 1 || *signature.at(1) != threshold.into() {
            return false;
        }
        let digest = poseidon_hash_span(
            array![
                'KrustyFalconV1', get_contract_address().into(), self.revision.read().into(),
                self.commitment.read(), hash,
            ]
                .span(),
        );
        let count = self.count.read();
        let mut next = 0;
        for i in 0..threshold {
            let offset = 2 + i * width;
            let Some(index): Option<u32> = (*signature.at(offset)).try_into() else {
                return false;
            };
            if index < next || index >= count {
                return false;
            }
            next = index + 1;
            let key = read_words(self, index * PUBLIC_KEY_FELTS, PUBLIC_KEY_FELTS);
            if !Falcon512ShakeVerifier::verify(
                digest, key.span(), signature.slice(offset + 1, SIGNATURE_FELTS),
            ) {
                return false;
            }
        }
        true
    }

    fn check_version() {
        let version = get_tx_info().unbox().version;
        assert(version == 3 || version == 0x100000000000000000000000000000003, 'v3 only');
    }

    fn validate(self: @ContractState) -> felt252 {
        check_version();
        let tx = get_tx_info().unbox();
        assert(verify(self, tx.transaction_hash, tx.signature), 'invalid quorum');
        starknet::VALIDATED
    }

    fn check_calls(calls: Span<Call>) {
        for call in calls {
            if *call.to == get_contract_address() {
                assert(
                    calls.len() == 1 && *call.selector == selector!("set_policy"),
                    'isolated policy call only',
                );
            }
        }
    }

    #[abi(embed_v0)]
    impl Account of ISRC6<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            check_calls(calls.span());
            validate(self)
        }
        fn __execute__(self: @ContractState, calls: Array<Call>) {
            assert(get_caller_address().is_zero(), 'protocol only');
            check_version();
            check_calls(calls.span());
            execute_calls(calls.span());
        }
        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            if verify(self, hash, signature.span()) {
                starknet::VALIDATED
            } else {
                0
            }
        }
    }

    #[abi(embed_v0)]
    impl Declare of IDeclarer<ContractState> {
        fn __validate_declare__(self: @ContractState, class_hash: felt252) -> felt252 {
            validate(self)
        }
    }

    #[abi(embed_v0)]
    impl Policy of IFalconMultisig<ContractState> {
        fn get_policy(self: @ContractState) -> (u64, u32, Array<felt252>) {
            (
                self.revision.read(),
                self.threshold.read(),
                read_words(self, 0, self.count.read() * PUBLIC_KEY_FELTS),
            )
        }
        fn set_policy(ref self: ContractState, threshold: u32, keys: Array<felt252>) {
            assert(get_caller_address() == get_contract_address(), 'account only');
            self.revision.write(self.revision.read() + 1);
            install(ref self, threshold, keys.span());
        }
        fn __validate_deploy__(
            self: @ContractState,
            class_hash: felt252,
            contract_address_salt: felt252,
            threshold: u32,
            keys: Array<felt252>,
        ) -> felt252 {
            validate(self)
        }
    }

    #[abi(embed_v0)]
    impl Relay of ISRC9_V2<ContractState> {
        fn execute_from_outside_v2(
            ref self: ContractState, outside_execution: OutsideExecution, signature: Span<felt252>,
        ) -> Array<Span<felt252>> {
            check_calls(outside_execution.calls);
            self.src9.execute_from_outside_v2(outside_execution, signature)
        }
        fn is_valid_outside_execution_nonce(self: @ContractState, nonce: felt252) -> bool {
            self.src9.is_valid_outside_execution_nonce(nonce)
        }
    }
}
