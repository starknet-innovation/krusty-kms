# Starknet L1 transactions: the body has a price and no priority

Status: built. It changes the format of
[2026-12-14](2026-12-14-starknet-l1-transactions.md) and the object of
[2026-12-21](2026-12-21-starknet-l1-transaction-body-wasm.md). The
deprecated types it keeps are gone since
[2026-12-24](2026-12-24-starknet-l1-slip27-and-fee-cap.md), which also adds a
field to a policy, a byte of flags and a transfer's token, changes how the
metadata is written, and hashes the chain's name where this note has the
network's id.

## Context

The network's reference implementation, `starknet-innovation/starknet-pq`,
changed how a transaction pays for gas in #648 (21 December 2026). A
transaction used to name two prices per unit of gas: `price`, the most it
paid, and `priority`, the most of that which went to the block's producer.
It now names one, `price`, and pays exactly that. The `priority` field left
the body, and with it the rule that a priority is at most the price.

Krusty's `l1_transaction` follows the reference. A body Krusty encodes with
a priority is not the body a node reads, and its hash is not the one the
network knows the transaction by.

## Change

```text
before  body = version (1) || sender (32) || nonce (u64)
            || price (u128) || priority (u128) || action || metadata
after   body = version (1) || sender (32) || nonce (u64)
            || price (u128) || action || metadata
```

Nothing else moves: the version byte is still 1, the hash is still
BLAKE2s-256 of `u32le(10)`, `SNPQ/TX/v0`, the network's id and the body, and
the action, the policy, the metadata and the signed transaction's two lists
are as the earlier note gives them. A body is 16 bytes shorter.

- **`krusty-kms`.** Two new types have the new format: `L1TransactionBody`,
  with `encode`, `decode`, `check` and `tx_hash`, and `L1SignedTransaction`,
  with `encode` and `decode`. They have no `priority` and no rule on one.
  `price` is documented as what the transaction pays, not a ceiling.
  `L1ActionBody` and `L1Transaction` keep the format of 4.3.0 and are
  deprecated. See Compatibility.
- **WASM.** The `L1TransactionBody` object loses `priority`. An object that
  still has one is refused as a field the shape does not name, like any
  other: it is not signed for with the field dropped.
- **C ABI.** Unchanged. It has no function that takes a body:
  `kms_l1_authorize_tx` and `kms_l1_verify_tx` take a hash.

The reference kept the version byte at 1 and the hash tag at `SNPQ/TX/v0`,
so nothing in the bytes says which of the two formats a body is in, and
Krusty does not try to tell them apart: the type a caller names decides the
format. Bytes or signatures made for the earlier format are to be discarded,
as the reference asks of its own users.

## What a node checks that Krusty does not

A node now refuses a price outside the bounds its network sets; an alert has
no upper bound. Those are parameters of the network, which `l1_transaction`
does not have, as before for the priority's caps. A wallet reads them from
the node.

## Compatibility

Krusty 4.3.0 is on crates.io with `L1ActionBody`, which has a public
`priority` field, and `L1Transaction`, which holds one. Removing the field
would break that release, so the new format has new types and the old ones
stay until the next major version removes them.

- **The old types do what they did.** They encode, decode, hash and refuse as
  in 4.3.0. The rules, the encoding of the shared fields and the handling of
  the two lists are the same code for both formats. That shared code takes
  `l1_transaction.rs` from 348 lines to 394, over the 350 above which the
  file-size baseline lists a file, so it is now listed. The old types are in
  `with_priority.rs`, which their removal deletes.
- **No conversion is offered.** `price` was the most a transaction paid and is
  now what it pays, so a caller chooses it again.
- **Generic types were not used.** A `L1Transaction<B = L1ActionBody>` would
  leave existing calls to `L1Transaction::decode` without a type to infer.
- **WASM breaks no release.** npm's 4.3.0 was built from the tagged commit,
  before the exports that take a body, so their object changes in place.

An authorization of an old body can authorize something else. The version byte
and the hash tag did not change, so the network cannot tell an old body's
hash from a new one's, and some bytes are a body in both formats: the
priority's first bytes are read as an action. A test builds one that pays
different accounts in each. Hence the deprecated type's advice not to sign
its hash.

## Verification

- The WASM export snapshot records the complete TypeScript declaration of
  `L1TransactionBody` without `priority`. The export freeze check compares
  that snapshot with the declaration in the WASM source.
- `tools/l1-transaction-vectors.py`, the second implementation of the body
  written from the reference's source, drops the field, and
  `tests/fixtures/l1_transaction_vectors.json` is its new output. The native
  tests and the WASM tests hold both builds to it.
- The one body the reference pins in
  `starknet-pq-ledger-core/src/transaction_test.rs` at `021ae68` is checked,
  bytes and its hash on network 42 at two triplet positions. Both hashes
  changed with #648 and are the reference's new ones.
- The tests that edit a byte at a position move by the sixteen bytes, and
  the layout tests write the new layout out.
- One native test holds that the earlier encoding of the first vector, with
  its priority, is refused by the new type.
- The deprecated types are held to what 4.3.0 was: the hash of each of its 13
  vectors, the two hashes the reference pinned then, and the digests of its
  three signed transactions.
- The three digests that pin Krusty's signed transactions are Krusty's own
  and were recomputed. They are not checked against the reference.
- The fixture was not run back through the reference itself after this
  change. The earlier note says when that was last done.

## Open

The format is still not released and may move again.
