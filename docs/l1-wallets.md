# Starknet L1 wallets

Use `krusty_kms::l1_devnet` and the `l1Devnet` binding functions with the
[public development network at
394f72f](https://github.com/starkware-libs/starknet-l1/tree/394f72fa921314a16971de754ad4e30bd4e31fa2).
The upstream format is experimental. Check the revision, genesis hash,
network ID, `tx_format` (`action_v1`) and allowed `schemes` against trusted
deployment information. Two networks with the same numeric ID can have
different genesis blocks. The transaction digest binds only the numeric ID.

The separate [`l1_transaction` API](design/2026-12-14-starknet-l1-transactions.md)
takes a network ID at hashing time and encodes a policy and optional metadata.
Both formats use version 1 and the hash tag `SNPQ/TX/ACTION/v0`. The policy
format hashes the network ID before the version byte. The devnet places it
immediately after the version byte in the body. Choose the format from
trusted deployment information before decoding. Never guess from the tag
or first byte. Never retry with another format. When upgrading from an
earlier devnet, discard stale unsigned requests, read fresh state and
obtain new approval before signing.

## From a wallet to the node

1. Derive the public key for a BIP-39 mnemonic, optional passphrase, scheme
   and index below 2³¹. Keep the scheme and index with the account. Never
   give a mnemonic to the node.
2. Use `l1_address` for the key hash. This is also the initial address.
   Keep the original account address after rotation. The new key gets its
   own hash and signs for that existing address.
3. Read the sender and any guardian definitions in force at the same tip.
   Check the nonce, pending changes and fee limits. Call `NetworkRules::check_body`
   with the expected sender, trusted network parameters and active definition.
   Use `AccountDefinition::initial(sender)` for an account with no stored row.
4. Show the network, sender, nonce, maximum price and priority, recipients
   and amounts, roles and all configuration effects before signing. For a
   change, show the result of `with_change`. **Every included change immediately
   cancels all waiting transfers and replaces any change still pending.**
   This includes rotations, guardian recovery and empty changes, even when
   the new definition takes effect later. Never sign a hash supplied by a peer.
5. Sign the reviewed body's `tx_hash()`. It covers the network and signer set.
   Verify the assembled `Transaction` with `NetworkRules::verify_transaction`.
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

## Wallet APIs

Rust owns the protocol. The bindings use the same eight operations. See
[WASM](../crates/wasm/README.md), [Swift](../packages/kms-swift/README.md),
[Kotlin and Java](../packages/kms-jvm/README.md), [Dart](../packages/kms-dart/README.md)
and the [C header](../packages/kms-c/include/kms.h). The table uses the
binding names. Swift and Dart expose them on `Kms`. Java uses `L1`.

| Operation | WASM, Swift, Kotlin, Java and Dart | C ABI 3.1 |
| --- | --- | --- |
| Derive the public key | `l1PublicKey` | `kms_l1_public_key` |
| Hash a public key | `l1Address` | `kms_l1_address` |
| Encode a complete definition | `l1DevnetEncodeDefinition` | `kms_l1_devnet_encode_definition` |
| Encode wallet JSON | `l1DevnetEncodeBody` | `kms_l1_devnet_encode_body` |
| Validate the body and calculate the ID | `l1DevnetTransactionHash` | `kms_l1_devnet_transaction_hash` |
| Sign the reviewed ID | `authorizeL1Transaction` | `kms_authorize_l1_transaction` |
| Verify the embedded key and signature | `verifyL1Authorization` | `kms_verify_l1_authorization` |
| Check signatures and assemble | `l1DevnetEncodeTransaction` | `kms_l1_devnet_encode_transaction` |

Tags 1 through 4 name SHA2-128s, BLAKE2s-128s, BLAKE2s-128f and SHA2-128f,
respectively. Never infer a tag from the length. Each role can use any
scheme allowed by the network and its active keys. See the [measurements](l1-benchmarks.md) for sizes
and latency. Run key derivation and signing on a worker thread.

- Pass raw bytes to native bindings. WASM uses `0x` and lowercase hex.
  Keys, addresses and transaction IDs are 32 bytes. A definition occupies
  up to 579 bytes, a body up to 855 and a signed transaction up to 35,099.
- The mnemonic and passphrase each accept at most 4,096 UTF-8 bytes.
  A missing passphrase means the empty string. A NUL inside a passphrase
  is significant. Wipe caller-owned buffers. Managed strings and compiler
  copies can outlive the call.
- Pass the body, then the owner authorization, then the guardian
  authorization for assembly. Supply `null` (`nil` in Swift, `NULL, 0` in C)
  for an absent role. Check both signer identities and account rules against
  trusted state. Assembly verifies the signatures over the exact body. A
  valid signature in the wrong role can still pass this structural check.
  To identify a signer, use the first byte as the tag and the next 32 as
  the public key, then check `l1Address` against that role's active keys.
  The bindings do not fetch or authenticate state.
- Only `true` verifies. In C require `KMS_OK` and `*out_valid == 1`.
  Unknown tags, malformed wire inputs and unsupported operations can return
  errors. Never fall back to a different scheme, format or hash on failure.
  A C output-size query does not validate the mnemonic.

## Reproduce the live compatibility check

The [CI workflow](../.github/workflows/l1-devnet.yml) compares the fixtures
with the public `ledger_core` implementation. It runs a real producer and
miner on loopback with a temporary mining cookie. It reports upstream
changes to the ledger, execution rules or API without building unreviewed
code. To repeat the live test from the Krusty root with Rust stable installed,
build the pinned node and the public watchtower setup example.

```sh
node_dir="$(mktemp -d)"
git clone https://github.com/starkware-libs/starknet-l1.git "$node_dir"
export SPQ_NODE_COMMIT=394f72fa921314a16971de754ad4e30bd4e31fa2
git -C "$node_dir" checkout --detach "$SPQ_NODE_COMMIT"
mkdir -p "$node_dir/crates/starknet-pq-devnet/examples"
cp tools/l1-watchtower.rs "$node_dir/crates/starknet-pq-devnet/examples/l1_watchtower.rs"
(cd "$node_dir" && cargo +stable build --locked --release -p starknet-pq-devnet \
    --bin spq-devnet --bin spq-miner --example l1_watchtower)
export SPQ_DEVNET="$node_dir/target/release/spq-devnet"
export SPQ_MINER="$node_dir/target/release/spq-miner"
export SPQ_WATCHTOWER="$node_dir/target/release/examples/l1_watchtower"
bash tools/check.sh l1-devnet
```

The suite starts six networks. It reads the sender's nonce before signing
each wallet JSON request and checks the ID returned by the node. The
nonce must advance by one on inclusion and stay unchanged on rejection.

The first five runs each check eleven inclusions. They exercise each of tags
1–4 alone, then a tag 3 owner and tag 4 guardian on a network allowing all four.

- Mining funds the sender. It pays a recipient and a second account, rotates
  its key and pays again. The second account also spends.
- The owner adds a guardian. They co-sign a delayed transfer. The guardian
  requests recovery. Check the immediate cancellation count and pending
  key. The owner then submits an empty change that supersedes the recovery.
  These runs check supersession while the recovery is pending.
- The node's public genesis fixture signs one setup change to install a
  Krusty key on the local watchtower. Krusty checks the owner's address,
  signature and requested change against the watchtower listed by the node.
  Krusty signs the alerts. The test checks the level, escalation and expiry.

Each run requires rejection of a damaged signature, a revoked key, an
unlisted watchtower, a missing guardian and a repeated alert level.

The sixth run pairs a tag 1 owner with a tag 3 guardian, whose signatures
have different lengths. Two guarded accounts request payments to the same
recipient. Recovery cancels only the second payment. The test waits up to
five minutes for the first payment to settle and the key change to take
effect. It checks the node's block time, both transaction statuses and the
recipient's final balance. The old key must fail and the recovered key must
authorize the next change. This run checks seven inclusions and one refusal.

See [fixture provenance](../crates/kms/tests/fixtures/README.md) and the
[design record](design/2026-12-16-starknet-l1-wallets.md) before updating the pin.

## Wallet input schema

`ActionBody::from_wallet_json` and the bindings use the same JSON input.
This is a Krusty construction API. Only the canonical binary output is
submitted to the network. The [request fixtures](../crates/kms/tests/fixtures/l1_request_vectors.json)
cover every action. Separate [definition fixtures](../crates/kms/tests/fixtures/l1_definition_vectors.json)
pair minimal and maximal configuration requests with canonical bytes.

```json
{
  "network": "42",
  "sender": "0xe733b4f3869d8a3504a9296fd69d979193055dccbfdd8a12acc8c368f79724d9",
  "nonce": "0",
  "price": "2",
  "priority": "1",
  "signer_set": "owner",
  "action": {
    "transfers": [
      {
        "recipient": "0x7777777777777777777777777777777777777777777777777777777777777777",
        "amount": "123"
      }
    ]
  }
}
```

- Keep `network` and `nonce` (u64), `price`, `priority` and `amount` (u128)
  as unsigned decimal strings from the start. Use no sign, exponent,
  separators or leading zeros. All amounts are in base units.
- Use `0x` and exactly 64 lowercase hex digits for addresses, key hashes
  and other 32-byte identifiers. Use `owner`, `both` or `guardian` for `signer_set`.
- Pass all seven fields below to `AccountDefinition::from_wallet_json` or
  `l1DevnetEncodeDefinition`. Bodies have no `declaration` field.
- Use exactly one action key. `transfers` takes one to sixteen payments
  with positive amounts. `alert` takes an integer level. `change_definition`
  takes a partial definition. Omitted fields retain their values. Use an
  empty array to remove all watchtowers.
- The input limit is 8,192 UTF-8 bytes. Unknown or duplicate fields are
  errors. Use literal strings without JSON escapes for decimal numbers,
  hex values and the signer set.

| Definition field | Accepted value |
| --- | --- |
| `key_hashes` | One to eight strictly increasing key hashes |
| `threshold` | Integer from one through the key count |
| `transfer_delay_seconds` | Integer from zero through the owner delay |
| `owner_delay_seconds` | Integer up to 31,536,000 |
| `recovery_delay_seconds` | Integer from owner delay through 31,536,000 with a guardian, or `null` to disable |
| `watchtowers` | Up to eight strictly increasing addresses |
| `guardian` | Address or `null` to remove the guardian |
