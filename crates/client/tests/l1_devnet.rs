//! Cross-test against a live Starknet L1 node: a transfer built, hashed,
//! signed and encoded by Krusty is submitted to the node and read back from
//! a block.
//!
//! Run with a node's API address and an account it has funded:
//!
//! ```bash
//! KRUSTY_L1_RPC_URL=http://127.0.0.1:9545 \
//!   cargo test -p krusty-kms-client --test l1_devnet -- --ignored --nocapture
//! ```
//!
//! The sender is account 0 of [`SEED`] under SLH-BLAKE2s-128f. The first run
//! prints its address and fails: fund that address on the devnet, then run
//! again. [`SEED`] is public, so the account must never hold anything of
//! value.

use krusty_kms::{
    l1_address, l1_authorize_tx_from_seed, l1_public_key_from_seed, L1Action, L1ActionBody,
    L1Scheme, L1Transaction, L1Transfer,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// A BIP-39 seed for devnets only.
const SEED: [u8; 64] = [0x4b; 64];
const SCHEME: L1Scheme = L1Scheme::SlhBlake2s128f;
/// The scheme's name in a node's `spq_getNetwork`.
const SCHEME_WIRE_NAME: &str = "slh_blake2s_128f";
const AMOUNT: u128 = 1_234;
const WAIT: Duration = Duration::from_secs(180);

struct Node {
    http: reqwest::Client,
    url: String,
}

impl Node {
    /// The `result` of one call. Submissions have a path of their own.
    async fn call(&self, method: &str, params: Value) -> Value {
        let path = if method == "spq_submitTransaction" {
            "/v0/submit"
        } else {
            "/v0"
        };
        let answer: Value = self
            .http
            .post(format!("{}{path}", self.url))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(answer.get("error").is_none(), "{method} failed: {answer}");
        answer["result"].clone()
    }

    async fn account(&self, address: &[u8; 32]) -> Value {
        self.call("spq_getAccount", json!({"address": hex0x(address)}))
            .await
    }

    /// The inclusion of the transaction with this hash, once a block has it.
    async fn inclusion(&self, tx_hash: &[u8; 32]) -> Value {
        let started = Instant::now();
        loop {
            let status = self
                .call("spq_getTransactionStatus", json!({"hash": hex0x(tx_hash)}))
                .await;
            if !status["inclusion"].is_null() {
                return status["inclusion"].clone();
            }
            assert!(
                started.elapsed() < WAIT,
                "not included after {WAIT:?}: {status}"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// A decimal string field of a node's answer.
fn number(value: &Value, field: &str) -> u128 {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("no `{field}` in {value}"))
        .parse()
        .unwrap()
}

fn address_of(account_index: u32) -> [u8; 32] {
    l1_address(
        SCHEME,
        &l1_public_key_from_seed(&SEED, SCHEME, account_index).unwrap(),
    )
}

/// A transfer of [`AMOUNT`] from account 0 of [`SEED`], signed by its key
/// alone, with its hash on `network_id`.
fn signed_transfer(
    network_id: u64,
    sender: [u8; 32],
    nonce: u64,
    price: u128,
    recipient: [u8; 32],
) -> ([u8; 32], L1Transaction) {
    let body = L1ActionBody {
        sender,
        nonce,
        price,
        action: L1Action::Transfers {
            triplet: 0,
            transfers: vec![L1Transfer {
                recipient,
                amount: AMOUNT,
            }],
        },
        metadata: None,
    };
    let tx_hash = body.tx_hash(network_id).unwrap();
    let authorization = l1_authorize_tx_from_seed(&SEED, SCHEME, 0, &tx_hash).unwrap();
    let transaction = L1Transaction {
        body,
        sender: vec![authorization],
        guardian: vec![],
    };
    (tx_hash, transaction)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a Starknet L1 node at KRUSTY_L1_RPC_URL and a funded sender"]
async fn a_krusty_signed_transfer_is_included_by_a_node() {
    let url = std::env::var("KRUSTY_L1_RPC_URL").expect("set KRUSTY_L1_RPC_URL to a node's API");
    let node = Node {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap(),
        url: url.trim_end_matches('/').to_string(),
    };

    let network = node.call("spq_getNetwork", json!({})).await;
    let network_id = u64::try_from(number(&network, "network_id")).unwrap();
    let price = number(&network["fee_params"], "min_price");
    assert!(
        network["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|scheme| scheme == SCHEME_WIRE_NAME),
        "the network has not enabled {SCHEME_WIRE_NAME}: {network}"
    );

    let sender = address_of(0);
    let recipient = address_of(1);
    let before = node.account(&sender).await;
    let balance_before = number(&before, "balance");
    assert!(
        balance_before > AMOUNT,
        "fund the sender {} on this devnet, then run again",
        hex0x(&sender)
    );
    let nonce = u64::try_from(number(&before, "nonce")).unwrap();
    let recipient_before = number(&node.account(&recipient).await, "balance");

    let (tx_hash, transaction) = signed_transfer(network_id, sender, nonce, price, recipient);
    let encoded = transaction.encode(network_id).unwrap();

    let submitted = node
        .call(
            "spq_submitTransaction",
            json!({"transaction": hex0x(&encoded)}),
        )
        .await;
    assert_eq!(
        submitted["hash"],
        json!(hex0x(&tx_hash)),
        "the node's hash of the transaction is not Krusty's"
    );
    let status = submitted["status"].as_str().unwrap();
    assert!(
        matches!(status, "pool" | "included"),
        "unexpected status: {submitted}"
    );

    let inclusion = node.inclusion(&tx_hash).await;
    println!("included: {inclusion}");

    let after = node.account(&sender).await;
    assert_eq!(number(&after, "nonce"), u128::from(nonce) + 1);
    assert_eq!(
        number(&node.account(&recipient).await, "balance"),
        recipient_before + AMOUNT
    );
    // The sender paid the amount and a fee of gas times the price it signed.
    let fee = balance_before - number(&after, "balance") - AMOUNT;
    assert!(
        fee > 0 && fee.is_multiple_of(price),
        "fee {fee} at price {price}"
    );
}
