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

## `serde_json`

The workspace requirement for `serde_json` moves from `1.0.138` to `1.0.157`,
the first release that clears RUSTSEC-2026-0649 and RUSTSEC-2026-0650, and
the lockfiles move from 1.0.154 to 1.0.157 with it: the root `Cargo.lock` and
the two probe lockfiles under `tools/memory-inspection/`.

Raising the requirement, not only the lockfile, matters for Rust applications
that depend on the published crates. They resolve `serde_json` from their own
lockfile, so the old requirement let them stay on an earlier release. The
crates parse JSON from outside the process (typed data, keystores, RPC
responses), so they now require the fixed release. 1.0.157 is a compatible
update for any `serde_json` 1.x user and its minimum Rust version (1.71) is
below the workspace's.
