# SNIP-12 domains hashed from their declared type

`compute_typed_data_message_hash` hashes the SNIP-12 domain from its declared
`StarknetDomain` or `StarkNetDomain` type, as starknet.js does (#276). The
domain's `revision` value selects the revision. The declared domain fields may
be any order or subset of `name`, `version`, `chainId` and `revision`, typed
`felt`, or `shortstring` in revision 1. The pinned `starknet-rust-core` decoder
accepts only the canonical domain type, so it decodes the message with that
type and placeholder domain values, and krusty hashes the domain itself. A
message field typed as the domain type is rejected (the decoder keeps the
domain type out of its type map, so the reference is undefined), so it can
never be hashed with that canonical type; a domain `primaryType` is hashed from the declared
type.

The rule stays exact-or-fail-closed. A domain value the type does not declare
is rejected, except `revision`, so a displayed value cannot go unsigned. Types
named after a built-in or preset type, ending in `*`, or with leading or
trailing whitespace are rejected, because starknet.js lets such a type shadow a
built-in, array or other declared type (and rejects presets) while the pinned
decoder resolves the built-in, the array or the trimmed name.

The domain handling lives in `crates/kms/src/typed_data_domain.rs`, which keeps
`typed_data.rs` and `typed_data_compat.rs` within their file-size ratchet.
`typed_data.rs` drops from 391 to 388 lines; it gains a doc line that a
digest is chain-bound only if the domain declares `chainId`.
`typed_data_compat.rs` (307 lines) falls under the soft limit and leaves the
baseline. One test file is added to the baseline:
`crates/kms/tests/typed_data_domain_rejections.rs` grows from 201 to 483 lines with the
new domain-type rejection cases, which belong next to the existing ones.
