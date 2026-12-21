# Per-value SNIP-12 felts

`encode_typed_data_value` returns the felt the SNIP-12 message hash commits to
for one value of a document's message (#280). Wallet approval cards print a
`merkletree` root or a revision 1 `string`'s ByteArray hash next to the value,
and only the encoder can produce those felts. A second implementation in a
caller could disagree with what is actually signed.

The value is located by a path from the message root (`["legs", "2", "tree"]`)
rather than starknet.js's `{ parent, key }` pair, which is ambiguous when a type
occurs more than once and lets a caller encode values the document does not
contain. A field name steps into a struct, a canonical decimal index into an
array or a merkle tree's leaves, and a variant name then an index into an enum's
tuple. Preset types are leaves, and a path that reaches the domain type
(stepping into it, or an empty path when it is the primary type) is refused,
because the pinned encoder only knows its placeholder definition.

The document first goes through the same decoding as
`compute_typed_data_message_hash` (a shared `decode` step), then the full
message hash is computed and discarded, so anything that function refuses,
domain included, is refused here too. The walk ends in the same `encode_value`
call, through the same caching encoder, with the same type reference the full
hash uses at that position. Errors are the same constant message, so no
attacker-controlled names are echoed.

The vectors in `snip12_encode_value_starknet_js_vectors.json` come from
starknet.js 10.8.0 `typedData.encodeValue`, and `npm run verify:snip12`
re-checks them in cross-compat CI with the pinned starknet.js (11.14.0 when
this landed). The walk lives in
`typed_data_value.rs` and the shared decode in `typed_data_decode.rs`, so
`typed_data.rs` does not grow and `typed_data_compat.rs` (already out of the
file-size baseline since #278) shrinks further. The shared decode includes
#278's declared-domain checks, and the domain is hashed from the declared type
it returns. No WASM or FFI binding is added; the Rust caller is wallet-core.
