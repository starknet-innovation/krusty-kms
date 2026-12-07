# Typed-data canonical shape and type-hash reuse

Two changes to `compute_typed_data_message_hash`, both private to
`krusty-kms`. Message hashes of accepted documents are unchanged.

## Object form only

The envelope, the domain and each declared type member are structs to the
decoders. A derived struct decoder also reads its value from a JSON array of
the fields in declaration order, so `["Example", "1", "SN_MAIN", "1"]` decoded
as a domain and `["a", "felt", null]` as a member. SNIP-12 and starknet.js
only describe the object form, and a signing UI that shows the JSON it was
given would show something other than named fields.

`decode_envelope` in `crates/kms/src/typed_data_guard.rs` now parses the
document once into a JSON value and requires an object at the root, an object
for `domain`, and an array of objects for every entry of `types`, before the
envelope is decoded. Message values are not affected: they are decoded into
an untyped value tree, where a struct value must already be an object.

## Type hashes

A SNIP-12 type hash covers the type's whole dependency signature. The pinned
encoder rebuilds and hashes that signature each time it is asked, and the
compatibility encoder asked once per struct value. `CachingEncoder` in
`crates/kms/src/typed_data_cache.rs` wraps the reference encoder for the
duration of one call and keeps each type hash after its first use, so the
cost is per type instead of per value.

A document with many distinct types still needs one hash per type, each over
its own dependency signature. That cost is bounded by the input size limit
and is not changed here.

## Baseline

`crates/kms/src/typed_data_compat.rs` shrinks from 383 to 382 lines, and
`.github/guardrails/file-size-baseline.json` records the new size. No
baseline grows.
