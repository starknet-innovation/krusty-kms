# Maintainability guardrails

Executable fitness checks that keep this workspace reviewable. Policy lives in
[`CONTRIBUTING.md`](../CONTRIBUTING.md); enforcement lives in CI.

## What CI enforces

| Check | Script / tool | Failure mode |
| --- | --- | --- |
| File-size ratchet | `.github/scripts/check-file-size-ratchet.sh` | Existing oversized files cannot grow; new files cannot exceed 500 lines |
| Function-size ratchet | `.github/scripts/check-code-complexity.py` | PR-head functions are compared to the base revision; new functions must remain at or below 80 lines |
| Cognitive complexity | Clippy `cognitive_complexity` | New control-flow complexity over Clippy's threshold fails the build |
| Scoped coverage floors | `.github/scripts/check-coverage-floors.sh` | Client crate and RPC-adapter directory coverage must meet committed line floors, which cannot decrease from the base revision |
| PR size | `.github/scripts/check-pr-size.sh` | >400 changed lines or >10 production Rust files without justification |
| Crate dependency DAG | `.github/scripts/check-dependency-layers.sh` | Forbidden `krusty-*` edges; unknown crates fail closed |
| `unsafe` policy | crate attrs + `.github/scripts/check-unsafe-allowlist.sh` | Missing `forbid`/`deny(unsafe_code)`; `allow(unsafe_code)` on any crate root but `crates/ffi`; stray `unsafe` (tokenised scan, self-tested by `test-check-unsafe-allowlist.sh`) |
| Secret hygiene | `.github/scripts/check-secret-hygiene.sh` + KMS Clippy `disallowed_methods` | `SecretFelt` Display / missing Debug redaction; production calls to upstream non-wiping `scrypt::scrypt` (including aliases) |
| Workflow action pinning | `.github/scripts/check-workflow-actions-pinned.sh` | Mutable refs, local actions, aliases, digest-less images, or invalid YAML in any workflow |
| Workflow hardening | `.github/scripts/check-workflow-hardening.sh` | Missing top-level `permissions` (or `write-all`), missing/excessive `timeout-minutes`, `actions/checkout` without `persist-credentials: false`, or `${{ ... }}` interpolation inside `run:` |
| FFI header freeze | `.github/scripts/check-ffi-surface.sh` | `kms.h` drift across packages |
| WASM export freeze | `.github/scripts/check-wasm-exports.sh` | `wasm_bindgen` surface drift |
| Design note | `.github/scripts/check-design-note.sh` | Public API / dep / surface changes without design note |
| Licenses & advisories | `deny.toml` + `cargo-deny` | Disallowed licenses, yanked crates, unknown sources; also weekly on `main` |
| rustdoc links | `cargo doc` + `RUSTDOCFLAGS` | Broken intra-doc links on publishable crates |
| Semver | `cargo-semver-checks` via locked rustdoc JSON | Feature PRs: breaking changes vs PR base, with `--release-type minor` so additions and deprecations pass. Release PRs (version changed): the actual increment vs the previous `v<version>` tag |
| Cross-compat vectors | `.github/workflows/cross-compat.yml` | Rust↔TS proof drift on touched crates |
| Ignored-test bitrot | `.github/workflows/ignored-integration.yml` | Weekly compile of `--ignored` harnesses |

Workflow entrypoint: [`.github/workflows/guardrails.yml`](../.github/workflows/guardrails.yml).
Push runs are limited to `main` (PR events cover branches) with a concurrency group.

### Merge gate

`.github/workflows/ci-gate.yml` publishes a single `CI gate` check on every pull
request. It waits for every other workflow run and check run on the PR head commit and
fails if any ends in a state other than success, neutral or skipped. The `main` ruleset
requires this one check from GitHub Actions instead of individual jobs, because most
workflows are path-filtered and a required job that never runs would block the PR
forever.

- Counted: the newest run of each workflow per event, including `push` runs on the PR
  branch, the GitHub Actions jobs of those runs, and check runs from other apps except
  review bots (the CodeRabbit app, the Copilot reviewer and GitHub-hosted `dynamic`
  workflows). Manual (`workflow_dispatch`) and scheduled runs, and jobs of superseded
  runs, are not counted.
- Not counted: legacy commit statuses, and anything that first appears on the commit
  after the gate has passed.
- After re-running a failed job, re-run `CI gate` too.
- The gate runs the PR's own copy of `ci-gate.yml`, so it catches honest failures, not
  a PR that edits the gate. Changes under `.github/` therefore require code-owner
  review, which is enabled on the `main` ruleset together with the `CI gate` check.

### npm trusted-publishing prerequisites

The `npm` GitHub environment is a required security control, not optional release
metadata. Repository administrators must configure it with at least one required
reviewer and exactly one custom deployment-branch policy named `main` before enabling
npm trusted publishing. A wildcard policy is not acceptable, and the generic
"protected branches" option is insufficient because it may admit protected release
branches. Enable prevention of self-review and disable administrator bypass as
defense-in-depth. The publish job queries the environment and its custom policies and
fails before package publication if the required controls are absent.

Configure npm's trusted publisher for this repository, the `publish-npm.yml` workflow,
and the `npm` environment. Do not add a long-lived npm token as a fallback. The workflow
passes only an inspected `.tgz` artifact to the privileged job, rejects any `scripts`
key in its package metadata, and invokes both `npm pack` and `npm publish` with
`--ignore-scripts`.

The workflow-action checker covers every file under `.github/workflows/`, not only
the publishing workflows: a mutable tag in an ordinary CI job runs with the
repository token and can poison caches or artifacts that later jobs consume. It
parses the workflow YAML structure rather than matching source text, so quoted,
flow-style, and explicit mapping keys cannot bypass it. Repository-local actions and
YAML aliases are prohibited in all workflows; this keeps nested action dependencies
from escaping the immutable-reference check. Job containers and service images must
also use immutable SHA-256 digests.

Release tooling is built from crates.io with `cargo install --version <exact> --locked`
rather than downloaded as prebuilt binaries: `wasm-pack` 0.15.0 produces the npm
package, the `wasm-bindgen` CLI it drives is installed at the `wasm-bindgen` version
in `Cargo.lock` by `.github/scripts/install-wasm-bindgen-cli.sh` (so the two cannot
drift) and `wasm-pack` runs with `--mode no-install`, which turns any attempt to
download a tool into a hard failure. `cargo-audit` 0.22.1 (`--deny warnings`) plus
`cargo-deny` 0.19.8 gate both publishing workflows before any token is minted.
`cargo publish --locked` then ships exactly the dependency graph those checks verified.

## Baselines

Committed under [`.github/guardrails/`](../.github/guardrails/):

- `file-size-baseline.json` — ratchet for files already over the soft limit
- `function-size-baseline.json` — recorded sizes for functions already over 80 lines;
  CI compares the PR head to base-revision source spans so a baseline edit cannot
  bypass the ratchet
- `coverage-floors.json` — minimum line coverage for critical crate / directory scopes;
  CI rejects lowered or removed floors relative to the base revision
- `ffi-kms.h.snapshot` — canonical C ABI header
- `wasm-exports.txt` — `wasm_bindgen` export surface, including the complete
  literal of each `typescript_custom_section`. Put the constant on its own
  line after the attribute. The scanner JSON-escapes the section so a
  multiline declaration occupies one snapshot entry.

Shared extraction logic lives in [`.github/scripts/lib/surfaces.py`](../.github/scripts/lib/surfaces.py)
so checkers and regenerators cannot drift.

Regenerate after an intentional change:

```bash
bash .github/scripts/regenerate-guardrail-baselines.sh
```

Then add a short design note under `docs/design/` explaining why the surface grew.
Baseline / FFI / WASM snapshot updates require a real `docs/design/*.md` file (a PR-body
`## Design` heading alone is not enough).

## PR size scope (intentional)

`check-pr-size.sh` measures **production Rust sources** under `crates/**` (excluding
`experimental/`). Guardrail shell/Python is out of scope for that metric so policy
tooling can evolve without fighting its own line budget. Review still applies to those
scripts; they are covered by the fitness suite instead.

## Local pre-commit

```bash
git config core.hooksPath .githooks
```

Requires bash ≥ 4. The hook runs `cargo fmt` plus the fast fitness scripts.

The same checks are available without installing the hook:

```bash
bash tools/check.sh quick       # formatting + fast fitness checks
bash tools/check.sh guardrails  # fitness checks only
bash tools/check.sh all         # native Rust + fitness + WASM boundary
```

`.github/workflows/rust.yml` calls the granular `tools/check.sh` modes, keeping the
local agent/contributor path and the core Rust CI commands in sync.

## Design notes

Non-trivial public API, dependency, or boundary changes need:

- `docs/design/YYYY-MM-DD-slug.md`, or
- a `## Design` section in the PR description (except for security/boundary baseline
  updates, which require the file)

Dependabot PRs (author `dependabot[bot]`) need no note for changed dependency
version requirements. Any other manifest change on them (a new or removed
dependency, `features`, `optional`, `package`, ...) still needs one, as do public
API and baseline/snapshot changes. A version bump of a dependency whose types are
public can still break the API; the semver job, not this check, covers that.
On `push` to `main` the exemption applies only when the push adds one commit
(squash, rebase or merge) directly on the previous `main` and that commit belongs
to the Dependabot PR. On Dependabot PRs, dependency entries are compared as
parsed TOML with version requirements masked, so a version-only bump passes
whatever its spelling, while a dependency rewritten into a different form (for
example `foo = "1"` to `foo = { version = "2" }`) still needs a note. This path
needs Python 3.11 or later (`tomllib`).

Keep notes to 1–2 pages: inputs/outputs, invariants, failure modes, and the
smallest interface that works.

## Dependency DAG

Allowed production edges:

```text
common
 ├── wallet-api ──► client, gateway
 ├── domain ──► gateway ──► oracle
 ├── crypto ──► kms ──► sdk ──► client
│                │       └──► wasm
│                └──────────► ffi (cabi)
└──────────────► (also used directly by gateway/client/wasm/ffi)
```

`controller` and `experimental/*` are also on the policy list so unknown crates fail
closed. `check-dependency-layers.sh` is the source of truth.

## Docs / missing docs trajectory

Publishable crates gate on **broken rustdoc links** today. Prefer documenting
every new `pub` item; a future ratchet may promote `missing_docs` crate-by-crate
once coverage is high enough.
