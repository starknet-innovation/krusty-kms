# The body of a Starknet L1 transaction in WASM

The browser extension can sign a Starknet L1 transaction hash with
`authorizeL1Transaction`, but it cannot yet compute that hash through Krusty:
`l1_transaction` is Rust only. This note adds two exports,
`encodeL1TransactionBody` and `l1TransactionHash`, and with them the first
structured Starknet L1 value to cross the WASM boundary: a body, and inside it
a policy. It fixes the shape that value has in JS.

## The shape

A body is a plain object, declared for TypeScript as `L1TransactionBody`. Its
fields have the names of `krusty_kms::L1TransactionBody` and of the types under it,
so one description serves both. Three names are not Rust's: `kind`, an
alert's `level` (a tuple variant in Rust), and a public key's `scheme_tag`
and `public_key` (`scheme` and `bytes` in Rust; `scheme_tag` is the name the
`l1_account` exports use for the same number).

```json
{
  "sender": "0xaa…aa",
  "nonce": "7",
  "price": "2000000000",
  "action": {
    "kind": "transfers",
    "triplet": 0,
    "token_id": 0,
    "transfers": [{ "recipient": "0x01…01", "amount": "1000000000000000000" }]
  },
  "metadata": null
}
```

- **Action.** `kind` says which: `"transfers"` (with `triplet`, `token_id` and
  `transfers`), `"change_policy"` (with `triplet` and `policy`) or `"alert"`
  (with `level`). A tagged union is what TypeScript narrows on.
- **Policy.** `keys`, `transfer_triplets`, `change_config_triplets`,
  `guardian`, `watchers`, `threshold_as_guardian`, `threshold_as_watcher` and
  `delayed_fee_cap`.
  A key is `{ first, second }`, each a `{ scheme_tag, public_key }`. A triplet
  is `{ guardian_required, owner_threshold, delay }`.
- **Bytes.** An address, a public key and the metadata are `0x` followed by 64
  lowercase hex digits, as in the `l1_account` exports.
- **Large integers.** The nonce (`u64`), and the price, an amount and a
  delayed fee cap (`u128`), are decimal strings. A JS number cannot hold
  them, and a `bigint` does not survive `JSON.stringify`, which a wallet uses
  to pass a request between its page, its service worker and a dapp. A string
  must be the integer's one decimal form: `"07"`, `"+7"` and `"7.0"` are
  refused, so that two strings never name the same body.
- **Small integers.** A triplet's position, a token's ID, a threshold, a scheme
  tag and a delay are numbers, exact and in range. The one token is 0, STRK. A
  delay is its tag on the wire, 0 to 11, and a scheme its tag, 1 to 4, as
  everywhere else in the WASM API.
- **Optional fields.** `metadata`, `guardian`, the two thresholds and a key's
  `second` may be absent, `undefined` or `null`. Nothing else reads as absent.

The chain ID is not in the object, as it is not in the body's bytes.
`l1TransactionHash` takes it apart, as the chain's name, for example
`"SNL1_TESTNET"`. It was a decimal `u64` until
[2026-12-24](2026-12-24-starknet-l1-slip27-and-fee-cap.md).

## Reading the object strictly

What a wallet signs is the bytes this object becomes, so the reading must not
guess, and above all must not drop a field. A dropped `metadata`, or a
dropped `guardian` in a new policy, leaves a valid body that is not the one
the caller meant, and the signature covers it.

Neither reader at hand is safe for that:

- `serde-wasm-bindgen`, which the crate uses for smaller inputs, looks up only
  the fields a struct declares. It never sees a misspelt or misplaced field,
  so it cannot refuse it.
- `JSON.stringify` writes `NaN` and `Infinity` as `null`, and leaves out a
  function, a symbol, and every property that is inherited or not enumerable.
  A threshold computed as `Number("")`, or a body built as a class with
  getters, would lose fields without an error.

So the object is read by a small reader of its own
(`l1_transaction/reader.rs`) into a `serde_json` value, and `serde_json` reads
the shape from that with unknown fields refused. The reader takes only plain
data: `null`, booleans, strings, integers a JS number holds exactly (`-0` is not one), lists and
objects.

- **An object** must have `Object.prototype` or `null` as its prototype. Every
  own property is read, enumerable or not, once. An `undefined` property is an
  absent one. A symbol key is refused.
- **A list** must have this realm's `Array.prototype` as its prototype and
  nothing but its items: no hole, no extra property. It is read by its
  indices, not through its iterator, which a page can replace.
- **Anything else is an error:** a `bigint`, a number with a fraction, a
  function, a symbol, a class instance, a `Map`, a `Date`, an `Array`
  subclass, an `undefined` list item.
- **A value that throws when read** (a revoked proxy, a getter that throws) is
  refused like the rest. No JS exception crosses the WASM frames, which would
  leak them.

It bounds what it copies into the module: a string or a key of more than 80
UTF-16 units, a list or an object of more than 64 entries, a nesting deeper
than eight, and more than 512 values in all are refused. A list is refused by
its `length`, before anything is read. The keys of an object, and of a proxy, are first
listed by the engine, whatever their number, so an object of millions of keys
costs the caller that listing. The largest body
holds 16 entries in a list, 66 characters in a string, six levels and fewer
than 250 values. The chain ID is held to the same 80 units before it is
copied.

Three things the reader cannot see, all the caller's own doing:

- A `Proxy` answers for its target. One that hides a field from `ownKeys`, or
  returns `undefined` for it, is read without that field.
- A property set on `Object.prototype` itself is no object's own property. It
  is not read, although `body.metadata` would find it.
- A list with a hole and as many extra properties has the count of a plain
  one. The hole is then read through the prototypes, where an index set on
  `Array.prototype` or `Object.prototype` fills it. With nothing set there it
  reads `undefined` and the list is refused.

An object or a list from another realm (an iframe, a `vm` context) has another
`Object.prototype` and is refused. A body that crossed by `postMessage` or
`JSON.parse` is of the receiving realm, and is read.

Serde also reads a struct from an array of its fields in order. The value
that was read is therefore written back and compared with what was given,
`null` fields apart. An array in the place of an object fails the comparison.

A getter or a proxy trap on the caller's object runs during the reading, once
per property read. The object is the caller's own, so this gives nobody
anything.

## Rules and errors

The exports apply no rule of their own beyond the shape. The Rust
`L1TransactionBody` judges the body, and its message, which names the first
rule broken, is the error thrown. An error about the shape starts with
`Invalid Starknet L1 transaction:`.

## Open before a release

The shape is new, and a release makes it hard to change. Four choices are the
maintainers' to confirm:

- **snake_case fields.** They are Rust's names, and the same in every
  binding. The JS functions themselves are camelCase.
- **The three names that are not Rust's**, listed above.
- **The TypeScript names** `L1PublicKey`, `L1AccountPolicy` and the others are
  those of the Rust types. A later export of one of those types as a class
  would need another name.
- **`null` or absent on the way out.** Decoding, which comes next, has to
  write optional fields one way. This note proposes `null`, so that a decoded
  body always has the same keys.

The shape is as provisional as `l1_transaction` itself. It is built from
the Rust `L1TransactionBody` field by field with no default, so a field added
to or removed from that type does not compile until the shape follows. A new
kind of action would compile, and would have no `kind` here until one is added.

## What is not here

- Decoding a body, which a wallet needs to show a transaction it was handed as
  bytes, and the signed transaction (`L1SignedTransaction`), which it needs to
  submit one. They use this shape and come next. They are apart to keep each
  change small.
- A builder for policies. `L1AccountPolicy::single_key` has no export: the
  object is short enough to write.

## Verification

`crates/kms/tests/fixtures/l1_transaction_vectors.json` holds thirteen bodies
with their encoding and hash, from `tools/l1-transaction-vectors.py`, which
was written apart from Krusty. The native tests build the same bodies in Rust.
The WASM tests write each as the object a JS caller passes and hold
`encodeL1TransactionBody` and `l1TransactionHash` to the fixture. So the
shape, the conversion and the WASM build are tied to the same bytes as the
native build, on every kind of action, a full policy and both extremes of the
integers.

The tests also cover what the boundary adds: unknown and missing fields at
each depth, arrays in the place of objects, integers that are not exact or
not canonical, byte strings that are not lowercase hex of the right length,
chain IDs that are no name, the values `JSON.stringify` would have dropped in
each optional field, lists that are not plain or whose iterator lies, values
that throw when read (two thousand times over, with the module still working
after), and each bound by its own message.

The export freeze (`.github/guardrails/wasm-exports.txt`) grows by four
lines: the two functions, the TypeScript declarations and the reader's
import of `Array.isArray`. No published Rust API and no dependency changes.
