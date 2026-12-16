# Starknet L1 wallets

Krusty targets the [public development network at
669b40a](https://github.com/starkware-libs/starknet-l1/tree/669b40ae36b21ae47023bd763af514fe44862fbe).
This protocol can change before launch. Pin the revision and verify the
network ID and scheme against a trusted wallet profile. A version byte of
one does not identify a unique development format.

## From a wallet to the node

1. Derive the public key for a BIP-39 mnemonic, optional passphrase, scheme
   and index below 2³¹. Keep the scheme and index with the account. Never
   give a mnemonic to the node.
2. Use `l1_address` for the key hash. An implicit account has this address.
   For a declared account, store the initial `L1AccountDeclaration`, including
   its public 32-byte salt. Its `address()` commits to that definition and
   salt. Keep using the original address after a key rotation.
3. Read the sender and, if needed, guardian definitions in force at the same
   tip. Check the nonce and pending changes. Use `L1NetworkRules::check_body`
   with the expected sender and trusted network parameters. An implicit
   account with no row uses `L1AccountDefinition::initial(sender)`. A new
   declaration uses `None` and nonce zero.
4. Show the network, sender, nonce, maximum price and priority, recipients
   and amounts, roles and all configuration effects before signing. For a
   change, show the result of `with_change`. An empty change requests
   cancellation of waiting transfers. Never sign a hash supplied by a peer.
5. Sign the reviewed body's `tx_hash()`. It covers the network and signer set.
   Verify the assembled `L1Transaction` with `L1NetworkRules::verify_transaction`.
   Signature verification by itself authenticates only the embedded key.
   A guardian's signer must belong to the guardian's own active definition.
6. Submit `0x` and the lowercase hex of `transaction.encode()?` to
   `spq_submitTransaction`. Compare the returned ID with the reviewed hash.
   Check inclusion and, for a delayed transfer, release. State may have
   changed between review and execution.

The public node accepts one signature per role. A definition can describe
a threshold above one, but a single signature cannot meet it. Do not install
such a policy expecting to spend from it on this node. Recovery requires an
enabled guardian and can name only keys and threshold. A guarded transfer
needs both signatures. Alerts require an approved watchtower and a configured
step. Level zero is encodable but raises no valid alert.

## Reproduce the live compatibility check

The [CI workflow](../.github/workflows/l1-devnet.yml) uses a clean public
checkout, locked dependencies, real signatures and a local producer and
miner. To reproduce it from the Krusty root with Rust stable installed,
choose a new temporary directory for the node.

```sh
node_dir="$(mktemp -d)"
git clone https://github.com/starkware-libs/starknet-l1.git "$node_dir"
export SPQ_NODE_COMMIT=669b40ae36b21ae47023bd763af514fe44862fbe
git -C "$node_dir" checkout --detach "$SPQ_NODE_COMMIT"
(cd "$node_dir" && cargo +stable build --locked --release -p starknet-pq-devnet --bin spq-devnet)
SPQ_DEVNET="$node_dir/target/release/spq-devnet" bash tools/check.sh l1-devnet
```

For each supported scheme, the miner funds a public test account on loopback.
Krusty declares the account, pays a recipient, rotates its key and pays again.
The test checks all three IDs, inclusion, active keys, nonce and recipient
balance. It also requires rejection of a damaged signature, the old key and
an alert from an unlisted address. No network wallet credentials are needed.
Tag 4 has independent SHA2-128f vectors but this node accepts only tags 1–3.
See [fixture provenance](../crates/kms/tests/fixtures/README.md) and the
[design record](design/2026-12-16-starknet-l1-wallets.md) before updating the pin.
