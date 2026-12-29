# Migrating from Krusty 4.x to 5.0.0

Status: pending. These are the notes for the breaking changes under
`## [Unreleased]`; 5.0.0 is not released.

The breaking changes are all in the Starknet L1 functions. Every other key and
address stays the same. The WASM package also refuses some malformed inputs it
used to accept: see `docs/design/2026-12-22-wallet-bindings.md`.

## Starknet L1 keys and addresses

`l1_public_key`, `l1_authorize_tx`, their `_from_seed` forms and the same
functions in WASM, C, Swift and the JVM give other keys, so other addresses,
for the same mnemonic, passphrase, scheme and index. The calls do not change,
and nothing fails: an account of 4.3.0 is just not found.

The network is not released and its test networks start over, so in most cases
a wallet needs only a fresh account and fresh test funds. To move what an
account of 4.3.0 holds on a network that still runs, if it never changed its
policy:

1. With 4.3.0, derive the old account's public key and address.
2. With 5.0.0, derive the new address. Build an `L1TransactionBody` that sends
   the balance, less the fee, from the old address to the new one, and take
   its `tx_hash`.
3. With 4.3.0, pass that hash to `l1_authorize_tx` for the old account.
4. With 5.0.0, put the authorization in an `L1SignedTransaction`, encode it
   and send it.

Do not encode the transaction with 4.3.0: its body format is not one a node
reads. The npm package's 4.3.0 has the same derivation and
`authorizeL1Transaction`.

An account that set a policy needs what that policy asks: the position of one
of its transfer triplets, and the signers it names. A policy may also name a
key or an address of 4.3.0 as a key, a guardian or a watcher. 5.0.0 cannot sign
for those, so replace them in such policies, with 4.3.0 signing the hash as in
step 3, before giving 4.3.0 up.

Stored Starknet L1 addresses and public keys must be derived again.

## Starknet L1 transactions

- `L1ActionBody` and `L1Transaction` are removed. Use `L1TransactionBody` and
  `L1SignedTransaction`. The new `price` is what a transaction pays, not the
  most it may pay: choose it again.
- `L1Action::Transfers` has a required `token_id`, the token that all its
  recipients are paid in: `L1TokenId::Strk`, or `0` in WASM. The network has no
  other. It is signed, so show it with the amounts.
- `L1AccountPolicy` has a required `delayed_fee_cap`, a `u128` in base units
  (a decimal string in WASM). Show it to the user as part of the policy. Use
  `L1_DEFAULT_DELAYED_FEE_CAP` if the owner has no preference: 10,000 STRK, in
  WASM the string `"10000000000000000000000"`. When changing a policy in
  force, carry its value over.
- The hash a transaction is signed by names its chain. `tx_hash`,
  `L1SignedTransaction::encode` and `decode` take an `L1ChainId` in the place
  of a `u64`: `L1ChainId::TESTNET`, or a name parsed from the `chain_id` of a
  node's `spq_getNetwork`. In WASM, `l1TransactionHash` takes the name, for
  example `"SNL1_TESTNET"`. Builds between 4.3.0 and 5.0.0 took a network number
  as a decimal string. Replace it: `"1"` is itself a well-formed name, so it is
  not refused, and gives a hash that no chain accepts.
- A hash or a signed transaction made with 4.3.0, or with a build between it and
  5.0.0, is not valid any more. Discard it, then build and sign again.
