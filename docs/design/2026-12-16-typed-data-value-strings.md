# Typed-data value strings

`compute_typed_data_message_hash` refuses a typed-data value that starknet.js
10.8.0 would read differently from the pinned encoder, instead of hashing it
(a `0X` hex value is normalised to `0x` rather than refused).
starknet.js reads a value string with `BigInt` first and falls back to a short
string; the pinned encoder applies narrower rules. A string the two read
differently would produce a digest that does not match starknet.js, so the
document is now refused (fail closed, as for other typed-data mismatches).

The checks live in a new private module, `crates/kms/src/typed_data_strings.rs`,
called from `encode_primitive` in `typed_data_compat.rs`. JSON numbers that
are not integers JavaScript holds exactly are refused in `typed_data_guard.rs`, and selector names
are hashed as starknet.js hashes them, which changes the digest of documents
using `__default__` or `__l1_default__`.

## Baseline

`crates/kms/src/typed_data_compat.rs` shrinks from 305 to 300 lines because
the old value-string handling moved into the new module. It is no longer in
`.github/guardrails/file-size-baseline.json` (#278 removed it), so there is
nothing to record. No baseline grows.
