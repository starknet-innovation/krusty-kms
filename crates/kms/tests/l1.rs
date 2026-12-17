//! Public API acceptance tests for Starknet L1 wallets.

#[path = "acceptance/l1_wallet.rs"]
mod wallet;

#[path = "acceptance/l1_authority.rs"]
mod authority;
#[path = "acceptance/l1_configuration.rs"]
mod configuration;
#[path = "support/l1.rs"]
mod support;
#[path = "acceptance/l1_transactions.rs"]
mod transactions;

#[path = "acceptance/l1_requests.rs"]
mod requests;
