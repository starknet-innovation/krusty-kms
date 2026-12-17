# SNIP-12 unit enum variants

`compute_typed_data_message_hash` encodes an enum value (revision 1) as the
hash of the selected variant's index followed by its encoded tuple elements.
For a unit variant, declared `()`, the tuple is empty, and Krusty, like the
pinned `starknet-rust-core` 0.20.0 encoder, hashed the index alone.
starknet.js 10.8.0 splits the text between the parentheses on commas, so `()`
gives one empty subtype. It keeps that empty string, and its Poseidon helper
reads `""` as zero, so it hashes `[index, 0]`.

A wallet on Krusty therefore signed a different hash from the one a dapp built
on starknet.js computes for the same card, with no refusal. That breaks the
exact-or-refuse rule from #108. Found by Bramble's P16 dapp fixtures (issue
#279).

## Choice

Krusty now hashes a unit variant as starknet.js does, appending one zero after
the index. The alternative was to refuse any document that selects a unit
variant, as the open #277 refuses shapes starknet.js reads differently. Refusal would
leave wallets unable to sign a valid SNIP-12 shape that dapps send, while
hashing as starknet.js matches what those dapps and the wallets built on
starknet.js expect. The zero cannot collide with another variant: a document
selects one variant by name, and its index is hashed first.

The SNIP-12 text
([`snip-12.md` at `b6cbf02`](https://github.com/starknet-io/SNIPs/blob/b6cbf02e1189f0bfd5a66438d162722900607c6f/SNIPS/snip-12.md))
gives `hash_array(type_hash(enum), variant_index, Enc[param1], ...)`, which
puts no zero after a unit variant's index. Neither starknet.js nor Krusty
follows that clause for any variant: both leave out the enum's type hash.
Krusty already matches starknet.js for every variant with a payload, so the
deployed encoder, not the text, decides here. A verifier that hashes the index
alone, such as `starknet-rust-core` 0.20, gets a different hash for a unit
variant after this change. The CHANGELOG says so.

Other tuple shapes with an empty slot, such as `(felt,)`, `(,felt)`,
`( )` and `(,)`, were already refused by the pinned parser and still are, so this rule
applies only to `()`. Variants with a payload hash as before.

`encode_enum` is shared by both revisions. Krusty still accepts some enum
documents that starknet.js refuses (an enum in a revision 0 document, an enum
as the primary type or as a tuple subtype), and those also take the zero now.
None is a shape starknet.js can sign. The open #277 refuses revision 0 enums;
refusing the others is left to a follow-up.

## Verification

Three vectors in `crates/kms/tests/fixtures/snip12_starknet_js_10_8_vectors.json`,
generated with starknet.js 10.8.0 `getMessageHash`, cover a unit variant at
index 0, one at a later index beside another field, and a unit variant inside
an array of structs next to a payload variant. The Rust test fails without the
fix, and the cross-test recomputes the hashes with starknet.js.
`crates/kms/tests/typed_data_unit_variant.rs` pins that the empty-slot shapes
above are still refused.

## Baseline

`crates/kms/src/typed_data_compat.rs` grows from 383 to 385 lines, recorded in
`.github/guardrails/file-size-baseline.json`. The rule belongs in
`encode_enum`, the one place an enum value is hashed.
