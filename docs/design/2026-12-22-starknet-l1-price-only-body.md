# Starknet L1 transactions: the body has a price and no priority

Status: built. It changes the format of
[2026-12-14](2026-12-14-starknet-l1-transactions.md) and the object of
[2026-12-21](2026-12-21-starknet-l1-transaction-body-wasm.md).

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

- **`krusty-kms`.** `L1ActionBody` loses its `priority` field. `encode`,
  `decode`, `check` and `tx_hash` lose the rule "a priority above the price".
  `price` is documented as what the transaction pays, not a ceiling.
- **WASM.** The `L1TransactionBody` object loses `priority`. An object that
  still has one is refused as a field the shape does not name, like any
  other: it is not signed for with the field dropped.
- **C ABI.** Unchanged. It has no function that takes a body:
  `kms_l1_authorize_tx` and `kms_l1_verify_tx` take a hash.

The reference kept the version byte at 1 and the hash tag at `SNPQ/TX/v0`,
so nothing in the bytes says which of the two formats a body is in, and
Krusty does not try to tell them apart. It reads and writes the new format
only. The earlier format is in no release of Krusty, and bytes or signatures
made for it are to be discarded, as the reference asks of its own users.

## What a node checks that Krusty does not

A node now refuses a price outside the bounds its network sets; an alert has
no upper bound. Those are parameters of the network, which `l1_transaction`
does not have, as before for the priority's caps. A wallet reads them from
the node.

## Compatibility

`L1ActionBody` and `L1Transaction` are in no released version of the crates:
they are in the notes of 4.3.0, which is prepared (#356) and not tagged, and
crates.io and npm are at 4.2.0 on 22 December 2026. The WASM exports that take a body are
under Unreleased. So this breaks no release, as long as it lands before
4.3.0 is tagged or published. It does break code written against `main`: a
Rust caller removes the field, and a JavaScript caller removes the property.
The semver check compares with `main`, which has the field, so it reports
the removal: a maintainer decides whether that is accepted for a type no
release has.

The 4.3.0 notes in `CHANGELOG.md` said a priority above the price is
refused. This change removes that sentence, since 4.3.0 is not tagged: a tag
on a commit that has this change then describes what it ships. Whether this
lands before the tag is the maintainer's call.

## Verification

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
  its priority, is refused.
- The three digests that pin Krusty's signed transactions are Krusty's own
  and were recomputed. They are not checked against the reference.
- The fixture was not run back through the reference itself after this
  change. The earlier note says when that was last done.

## Open

The format is still not released and may move again.
