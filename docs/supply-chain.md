# Supply-chain notes

Records of provenance checks and pinning policy for dependencies that are not
plain crates.io semver deps. Update this file when re-verifying or when the
policy changes.

## `starknet-rust` crate family (production RPC/signer stack)

Verified 2026-08-10 against the crates.io API (audit finding M-19 in #46):

- **Publisher**: [Software Mansion](https://github.com/software-mansion) — the
  Starknet Foundry team. Crate owners are `Arcticae` (Tomasz Rejowski,
  Software Mansion) and the GitHub team `software-mansion:starknet-foundry`.
- **Repository**: <https://github.com/software-mansion/starknet-rust>
- This is the Software Mansion-maintained continuation of the `starknet-rs`
  stack, distinct from the upstream `starknet` crate. Provenance is considered
  verified; re-check owners when bumping major versions.

## Release path protections (GitHub)

- `crates-io` and `npm` are protected environments: required reviewers plus a
  custom deployment policy (`v*` **tags** for crates.io, because releases are
  tag-triggered; the `main` **branch** for npm). Both publish workflows read
  the environment through the read-only `GITHUB_TOKEN` and fail before minting
  a token if either control is missing. Configuration details and the exact
  checks are in [`crates-release.md`](crates-release.md#repository-protection).
- Two tag rulesets protect `v*` tags (created 2026-09-02): **creation** and
  **immutability** (update, deletion, non-fast-forward), both `active` on
  `refs/tags/v*` with the repository Admin role as the only bypass actor. The
  `crates-io` environment is configured (three required reviewers, prevent
  self-review on, administrator bypass on, one `v*` tag deployment policy) and
  passes the publish workflow's check. Details and payloads are in
  `crates-release.md`.
- Every `uses:` in every workflow is pinned to a commit SHA and checked by
  `.github/scripts/check-workflow-actions-pinned.sh`; release tooling
  (`wasm-pack`, the `wasm-bindgen` CLI, `cargo-audit`, `cargo-deny`) is built
  from crates.io with `cargo install --version <exact> --locked`; and
  `cargo publish --locked` ships the dependency graph CI verified. The
  `wasm-bindgen` CLI is pinned to the `wasm-bindgen` version in `Cargo.lock`
  by `.github/scripts/install-wasm-bindgen-cli.sh`, and `wasm-pack` runs
  with `--mode no-install`, so it uses that binary instead of downloading an
  unverified prebuilt tarball from GitHub releases (2026-11-04).

## Duplicate dependency versions (`cargo deny check bans`)

`deny.toml` sets `multiple-versions = "deny"`: a new duplicate crate version fails CI
unless it is listed under `[bans].skip` together with the transitive path that forces
it. Each entry is a version krusty does not use directly. Most are older generations
a third-party stack has not left (RustCrypto 0.10, rand 0.8, syn 2). `base64` 0.23
is the other way around: `reqwest` 0.13.5 moved ahead of the rest of the graph.
Reviewed 2026-10-07 after upgrading to starknet-rust 0.20.0 and disabling
signers' `keystore` feature. The eth-keystore-only allowances and hmac 0.12
are removed; rfc6979 now requires 0.5 alongside k256's 0.6:

| Skipped version | Forced by | Drops when |
| --- | --- | --- |
| crypto-common 0.1, sha2 0.10, digest 0.10, block-buffer 0.10, cpufeatures 0.2 | lambdaworks-crypto, blake2, ed25519-dalek / curve25519-dalek | those dependencies move to RustCrypto 0.11 |
| rfc6979 0.5 | `starknet-rust-crypto 0.20.0` (k256 0.14 requires 0.6) | starknet-rust-crypto moves to rfc6979 0.6 |
| num-bigint 0.4, sha3 0.10, keccak 0.1, rand 0.8, rand_core 0.6 | `starknet-types-core 0.2.4 → lambdaworks-math / lambdaworks-crypto 0.13` (also starknet-rust-core, nkeys) | lambdaworks and starknet-rust move to num-bigint 0.5 / rand 0.10 |
| pkcs8 0.10, spki 0.7, der 0.7, const-oid 0.9, signature 2 | `async-nats 0.50 → nkeys 0.4 → signatory 0.27 / ed25519-dalek 2` (only behind `krusty-kms-client/nats`) | nkeys moves to pkcs8 0.11 / signature 3 |
| getrandom 0.2 | `krusty-kms-wasm` / `mental-poker-wasm` add it with the `js` feature so rand_core 0.6 consumers work in browsers; ring 0.17 also uses it | no rand_core 0.6 consumer is left in the wasm graph |
| syn 2 | every proc-macro crate except async-trait 0.1.92 (already on syn 3) | the proc-macro ecosystem finishes the syn 3 transition |
| base64 0.23 | `reqwest` 0.13.5 direct dependency. `hyper-util` 0.1.20 (also inside reqwest), `async-nats` 0.50, `starknet-rust-core` 0.20.0, `tokio-websockets` 0.10.1, and `krusty-kms` stay on 0.22 | those crates and `krusty-kms` move to base64 0.23 |

The lockfile also lists rand 0.9, rand_core 0.9, and getrandom 0.3. They are reached
only through `proptest` as a dev-dependency of the experimental `mental-poker` crate,
so `cargo deny check bans` does not report them and no skip is needed; if a production
crate ever pulls them in, the gate fails and a justified skip (or an upgrade) is required.

When a skip stops matching anything, `cargo deny` warns; delete the entry rather than
leaving a stale allowance. Prefer `skip` over `skip-tree`: a subtree skip would also
accept duplicates introduced later underneath it.

Resolved 2026-09-02: `krusty-kms` now signs with `starknet-rust-crypto` 0.19.1 (the
version the `starknet-rust` 0.19.1 stack already links) instead of a second 0.9.0
copy, which removed `starknet-rust-crypto` 0.9.0, `starknet-rust-curve` 0.6.0 and
`crypto-bigint` 0.5.5 from the lockfile.

## Workspace audit exceptions

The workspace-root [`.cargo/audit.toml`](../.cargo/audit.toml) temporarily ignores
[RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html), which
marks `chrono` unmaintained. Cargo records it in `Cargo.lock` as an optional
`serde_with` dependency. CI and both publishing workflows run
`bash tools/check.sh audit`, which fails if any workspace build with all features
and targets can reach `chrono` and treats all other audit warnings as errors.
Remove the exception and its reachability check when `chrono` leaves `Cargo.lock`.

Both `.cargo/audit.toml` and `deny.toml` also ignore
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620), an AVX-512
backend bug in `curve25519-dalek` (1.1.0 through 5.0.0). The lockfile has
`curve25519-dalek` 4.1.3, reached only through
`krusty-kms-client/nats → async-nats → nkeys → ed25519-dalek 2`, which NATS uses
for nkey authentication. In 4.x the affected backend is selected only on a nightly
compiler and an AVX-512 IFMA/VL CPU; Krusty's builds and CI use stable and set no
`curve25519_dalek_backend` cfg. Even when enabled, the advisory's worst case for
`ed25519-dalek` is a valid signature being rejected. No Krusty crate uses
`curve25519-dalek` or `ed25519-dalek` directly. A downstream application that
enables `nats`, builds with nightly and runs on an AVX-512 IFMA CPU would select the
affected backend; there the impact is limited to NATS nkey signatures being wrongly
rejected. `bash tools/check.sh audit` fails unless the dependency graph has exactly one
`curve25519-dalek` 4.x, its only dependent is `ed25519-dalek`, and the only
dependent of `ed25519-dalek` is `nkeys` (5.0.0 selects the backend on stable, so
the exception does not cover it). Remove the exception and that check when `nkeys`
moves to `curve25519-dalek` 5.1 or later.

## `account_sdk` (Cartridge Controller, git-only)

- Used only by `crates/controller`, which is **workspace-excluded** and
  `publish = false`. It must not be wired into production builds without a
  security review of its dependency stack.
- Pinned by **commit rev** (not tag) in `crates/controller/Cargo.toml`: git
  tags are mutable, so a tag pin could be silently repointed upstream.
- Its cargo-audit ignores live in `crates/controller/.cargo/audit.toml`,
  scoped to that crate. Root exceptions apply to the production lockfile and
  are documented under [Workspace audit exceptions](#workspace-audit-exceptions).
- The crate is its own workspace root (`[workspace]` in its manifest), so it
  resolves into `crates/controller/Cargo.lock`, never into the production
  lockfile. Audit it from its own directory so cargo-audit reads that file:

  ```bash
  cd crates/controller
  cargo generate-lockfile   # network: fetches the pinned account_sdk rev
  cargo audit --deny warnings
  cargo test --locked --features sdk
  ```

- **Status 2026-09-02 (audit finding M-9): the crate does not resolve.**
  `account_sdk` at the pinned rev `4ec2e4fc` (tag v0.10.1, which is also the
  tip of upstream `main`) requires `starknet-types-core = "=0.2.0"`, while
  `krusty-kms-common` has required `^0.2.4` since the 0.6.0 workspace bump.
  Cargo resolves optional dependencies into the lockfile, so even the default
  feature set fails to generate `Cargo.lock`; no lockfile, audit, or CI job can
  exist until one of these happens:
  - upstream `cartridge-gg/controller-rs` relaxes the `starknet-types-core`
    pin — re-verify the new rev's owners and dependency stack before bumping
    `rev`, and record the tag it corresponds to; or
  - the adapter stops depending on the `krusty-kms-common` /
    `krusty-kms-wallet-api` path crates and carries the small `Address`,
    `ChainId`, and `Tx` surface it uses.

  Until then the ignore list in `crates/controller/.cargo/audit.toml` cannot be
  re-verified and should be treated as stale.
