# Typed-data value strings

`compute_typed_data_message_hash` refuses a typed-data value that starknet.js
10.8.0 would read differently from the pinned encoder, instead of hashing it
(a `0X` hex value is normalised to `0x` rather than refused). Text holding a
character below U+0010 stays refused even though starknet.js 11.x encodes it
as the pinned encoder does, because 10.x and 11.x disagree on it.
starknet.js reads a value string with `BigInt` first and falls back to a short
string; the pinned encoder applies narrower rules. A string the two read
differently would produce a digest that does not match starknet.js, so the
document is now refused (fail closed, as for other typed-data mismatches).

The checks live in a new private module, `crates/kms/src/typed_data_strings.rs`,
called from `encode_primitive` in `typed_data_compat.rs`. JSON numbers that
are not integers JavaScript holds exactly are refused in `typed_data_guard.rs`, and selector names
are hashed as starknet.js hashes them, which changes the digest of documents
using `__default__` or `__l1_default__`.

Numeric felt-like strings must also be below the field prime, as in
starknet.js; the pinned encoder would otherwise reduce them. The check parses
the value and refuses it unless it prints back as itself, after a length
check, so no big-integer code is needed. Preset values (`u256`,
`TokenAmount`, `NftId`) reach the pinned encoder whole, so
`as_starknet_js_reads` also checks their members by their preset types.

`decode_envelope` refuses a document that declares more than 128 types, as
hardening for every entry point that shares the decode. Real documents
declare a handful.

## Baseline

`crates/kms/src/typed_data_compat.rs` shrinks from 305 to 300 lines because
the old value-string handling moved into the new module. It is no longer in
`.github/guardrails/file-size-baseline.json` (#278 removed it), so there is
nothing to record. No baseline grows.
