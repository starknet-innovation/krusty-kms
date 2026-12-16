# Typed-data value strings

`compute_typed_data_message_hash` refuses a typed-data value that starknet.js
10.8.0 would read differently from the pinned encoder, instead of hashing it.
starknet.js reads a value string with `BigInt` first and falls back to a short
string; the pinned encoder applies narrower rules. A string the two read
differently would produce a digest that does not match starknet.js, so the
document is now refused (fail closed, as for other typed-data mismatches).

The checks live in a new private module, `crates/kms/src/typed_data_strings.rs`,
called from `encode_primitive` in `typed_data_compat.rs`. JSON integers that
JavaScript would round are refused in `typed_data_guard.rs`, and selector names
are hashed as starknet.js hashes them.

## Baseline

`crates/kms/src/typed_data_compat.rs` shrinks from 383 to 378 lines because
the old value-string handling moved into the new module, and
`.github/guardrails/file-size-baseline.json` records the new size. No baseline
grows.
