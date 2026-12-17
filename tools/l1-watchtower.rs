//! Build only as an example in the pinned public starknet-pq-devnet checkout.
//! The five-account local network has one watchtower. Its public genesis key
//! authorizes exactly the setup action. Krusty signs the alerts that follow.

use ledger_core::{
    Action, ActionBody, Amount, BoundedVec, BySignerSet, DefinitionChange, Encode, KeyHash,
    NetworkId, Nonce, SignatureScheme, SignerSet, Transaction,
};
use starknet_pq_devnet::chain_params::{ChainParams, FundedAccounts};
use starknet_pq_p2p::scheme_set::SchemeSet;
use std::io::Write;

fn main() {
    let mut args = std::env::args().skip(1);
    let schemes: Vec<_> = args
        .next()
        .unwrap()
        .split(',')
        .map(|name| {
            SignatureScheme::ALL
                .into_iter()
                .find(|s| s.name() == name)
                .unwrap()
        })
        .collect();
    let owner: [u8; 32] = serde_json::from_str(&args.next().unwrap()).unwrap();
    let sequence: u64 = args.next().unwrap().parse().unwrap();
    assert!(args.next().is_none());
    let params = ChainParams {
        network: NetworkId(42),
        difficulty: 1_000_000,
        schemes: SchemeSet::new(&schemes).unwrap(),
        num_funded_accounts: 5,
        block_interval_secs: 1,
        difficulty_period_blocks: None,
    };
    assert_eq!(params.watchtower_indexes(), [2]);
    let accounts = FundedAccounts::new(&params);
    let key = accounts.key(2);
    let body = ActionBody {
        version: Default::default(),
        network: params.network,
        sender: key.address(),
        nonce: Nonce(sequence),
        price: Amount(2),
        priority: Amount(1),
        signer_set: SignerSet::Owner,
        action: Action::ChangeDefinition(DefinitionChange {
            key_hashes: Some(BoundedVec::new(vec![KeyHash::from(owner)]).unwrap()),
            ..DefinitionChange::default()
        }),
    };
    body.check().unwrap();
    let authorization = key.authorize_tx(&body.action_hash()).unwrap();
    let tx = Transaction::Action {
        body: Box::new(body),
        authorization: BySignerSet::Owner(authorization),
    };
    tx.verify_signatures().unwrap();
    std::io::stdout().write_all(&tx.encode()).unwrap();
}
