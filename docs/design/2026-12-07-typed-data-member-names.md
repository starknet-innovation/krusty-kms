# Typed-data member names

`compute_typed_data_message_hash` rejects a document in which a declared type
lists the same field or variant name twice. SNIP-12 gives such a type no
defined meaning: a struct value is encoded one declared field at a time, each
looked up by name, so two declarations of one name cannot both be satisfied by
distinct message fields.

The check reads the decoded type definitions, not the JSON text, so it sees
the members exactly as the encoder does. It lives in a new private module,
`crates/kms/src/typed_data_guard.rs`, together with the existing
duplicate-JSON-key helper that moved out of `typed_data_compat.rs`.

## Baseline

`crates/kms/src/typed_data_compat.rs` shrinks from 385 to 383 lines because of
that move, and `.github/guardrails/file-size-baseline.json` records the new
size. No baseline grows.

## Lockfile

`Cargo.lock` moves `serde_json` from 1.0.154 to 1.0.157, the first release
that clears RUSTSEC-2026-0649 and RUSTSEC-2026-0650. The workspace requirement
(`1.0.138`) is unchanged. The lockfiles under `tools/memory-inspection/` are
not audited by CI and are left as they are.
