# Native Falcon multisig

We need a Starknet account that verifies a quorum in a single transaction.
The existing governance wallet requires a separate on-chain confirmation
from each owner. Its public API and transport stay unchanged.

The new [account](../../contracts/falcon_multisig/README.md) composes OZ
SRC5 and SRC9 with Krusty policy storage and a pinned OZ verifier. A single
self-call replaces the full policy atomically. Eight owners bound storage
and duplicate checks. Three signatures bound typical validation cost.
The limit still requires transaction simulation. Each signer uses an
independent Falcon key. A policy commitment and monotonically increasing
revision scope each approval to one account configuration.

The additive Rust API owns public policy encoding, address calculation,
digest derivation, verification and assembly. It reuses existing signing
and packing code. Applications own trusted policy reads, transaction
review, approval delivery and broadcast. No new Rust dependency, signer
derivation, FFI or WASM export is required. The Rust example generates
cross-language fixtures for the contract tests.
