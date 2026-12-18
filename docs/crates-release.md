# crates.io release playbook

This is the required process for publishing the Rust crates in this workspace. It is
for maintainers and automated agents. It does not cover the WASM npm package; that
package is released by [`.github/workflows/publish-npm.yml`](../.github/workflows/publish-npm.yml).

## Release contract

- The only publishing path is [`.github/workflows/publish.yml`](../.github/workflows/publish.yml).
  Do **not** run `cargo publish` locally or add a long-lived crates.io token to GitHub
  or the local environment.
- The workflow obtains a short-lived crates.io token using GitHub Actions OIDC, publishes
  through it, and revokes the token when the job ends.
- The workflow runs only when a `v*` tag is pushed. The tag must be named
  `v<workspace-version>` and must point to a commit reachable from `main`.
- The protected GitHub `crates-io` environment requires approval from one of its
  configured reviewers before the workflow can obtain a publishing token. Repository
  administrators may explicitly bypass that review for an urgent or maintainer-led
  release.
- Every release needs a dated `CHANGELOG.md` entry named `## [<workspace-version>] -
  YYYY-MM-DD` with at least one release-note bullet. CI checks it on a version-bump PR
  and the publishing workflow checks it again before authentication.
- Normal feature and fix PRs must not bump the root workspace version. Keep their
  notes under `## [Unreleased]`; create the dated entry and bump the version only in a
  focused release PR. Read every `## [Unreleased]` bullet before choosing the
  increment. The crates follow semver:
  - **patch**: every bullet is `Fixed` or `Security`;
  - **minor**: any `Added`, `Deprecated` or non-breaking `Changed` bullet;
  - **major**: any bullet marked **Breaking**, or any `Removed` entry (removing public
    API is breaking even without the marker).

  The release PR picks the bump from `## [Unreleased]`, and `cargo-semver-checks`
  (`.github/scripts/check-semver.sh`) enforces it on two paths:
  - **Workspace version unchanged (feature PR):** compares against the base branch
    with `--release-type minor`. Additions and deprecations pass; breaking changes
    fail.
  - **Version changed (release PR):** compares against the previous release tag
    `v<base version>` with no release-type override, so CI checks the actual
    increment against everything merged since that release. A patch bump over pending
    `Added` or `Deprecated` changes fails ("requires new minor version"). A missing
    tag fails closed.

  A breaking change is not merged past a red semver check within a major; it waits
  for the next major plan and lands in that major's release PR, the only PR checked
  at its actual increment. The job has no lint for a changed return type on an inherent method or
  free function, so a type change that breaks callers can still pass it: treat such a
  change as **Breaking** by hand. A deterministic key/address change for valid
  inputs is also **Breaking** even when signatures are unchanged; provide a
  recovery/migration path for accounts using the old derivation. CI compares the release PR's base version
  with the latest published `krusty-kms` version on crates.io, so a second release
  bump cannot merge while the previous version is still unpublished.
- Release tags are immutable. Never delete, move, recreate, or force-push one.

The workflow publishes these crates in dependency order:

1. `krusty-kms-common`
2. `krusty-kms-wallet-api`
3. `krusty-kms-domain`
4. `krusty-kms-crypto`
5. `krusty-kms`
6. `krusty-kms-sdk`
7. `krusty-kms-client`
8. `krusty-kms-gateway`

Before every release, confirm that every crate above has a crates.io trusted publisher
configured for this repository, the `publish.yml` workflow, and the `crates-io`
environment. If the configuration does not match, stop and correct it in crates.io;
do not fall back to an API token.

## Repository protection

Two GitHub-side controls back the workflow's own checks. Both are configured by a
repository administrator; the workflow verifies the first at runtime and fails before
requesting a crates.io token if it is missing.

### `crates-io` environment

The `publish` job runs in the `crates-io` environment and requires:

- at least one **required reviewer**, with *prevent self-review* enabled so the tag
  pusher cannot approve their own release through the normal review path, and *allow
  administrators to bypass* enabled so an administrator can explicitly start the
  waiting publish job without a second reviewer — the workflow checks all three;
- **deployment branches and tags** set to *Selected branches and tags* with exactly
  one rule: a **tag** pattern `v*`. Releases are tag-triggered, so a branch-only rule
  such as `main` would block every run; the workflow separately proves the tag is
  reachable from `main` and matches the workspace version.

The environment check in `publish.yml` reads the environment through the read-only
`GITHUB_TOKEN` and fails unless both conditions hold. Configure or verify them with:

```bash
gh api repos/starknet-innovation/krusty-kms/environments/crates-io \
  --jq '{can_admins_bypass, reviewer_rule: ([.protection_rules[] | select(.type=="required_reviewers") | {prevent_self_review, reviewers: [.reviewers[].reviewer.login]}][0]), policy: .deployment_branch_policy}'
gh api repos/starknet-innovation/krusty-kms/environments/crates-io/deployment-branch-policies \
  --jq '.branch_policies[] | {name, type}'
```

### Release-tag rulesets

Release tags are immutable by convention; tag rulesets make that a server-side
guarantee. Two rulesets exist (created 2026-09-02, ids 22105094 and 22105099):

1. **Release tags: creation** — only bypass actors may push a `v*` tag.
2. **Release tags: immutability** — nobody may update, delete, or force-move an
   existing `v*` tag except bypass actors.

Both use the repository **Admin** role as the sole bypass actor (the rulesets API
accepts `Team`, `RepositoryRole`, `OrganizationAdmin`, and `Integration` actors, not
individual users, and this repository has no team with access). Keeping the
two rulesets separate matters when the bypass sets diverge: if a maintainers
team is later given the creation bypass, do **not** add it to the immutability
ruleset, otherwise a compromised maintainer write token could repoint a published
tag. An Admin bypass on the immutability ruleset does not widen what admins can
already do (they can edit or disable the ruleset in settings, which is audited),
but it does mean a compromised **admin** token can move a tag; drop the bypass
actor from that ruleset if the release flow never needs it.

To recreate them (administrator, `repo` scope):

```bash
gh api -X POST repos/starknet-innovation/krusty-kms/rulesets \
  --input - <<EOF
{
  "name": "Release tags: creation",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }
  ],
  "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
  "rules": [ { "type": "creation" } ]
}
EOF
gh api -X POST repos/starknet-innovation/krusty-kms/rulesets \
  --input - <<EOF
{
  "name": "Release tags: immutability",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [
    { "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }
  ],
  "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
  "rules": [
    { "type": "update" },
    { "type": "deletion" },
    { "type": "non_fast_forward" }
  ]
}
EOF
```

`actor_id` 5 is the Admin repository role; to hand tag creation to a team instead,
replace that entry in the **creation** ruleset with
`{ "actor_id": <team id>, "actor_type": "Team", "bypass_mode": "always" }`
(`gh api orgs/starknet-innovation/teams/<slug> --jq .id`). Review the live state with
`gh api repos/starknet-innovation/krusty-kms/rulesets` and keep both rulesets
`active`; never switch one to `evaluate` to get a release through — fix the tag flow
instead.

## Prepare a release

1. Begin from current `main`, whose workspace version must match the latest published
   `krusty-kms` version, and make a focused release branch. Do not create a second
   version bump while a previous release version is pending publication.
2. Change the root `[workspace.package].version` in `Cargo.toml`. Workspace crates
   inherit this version; do not assign a one-off version to an individual published crate.
   Internal `krusty-kms-*` path dependency requirements (normally `<major>.0.0`; some
   may have a higher lower bound, see below) need no move for compatibility on patch
   and minor releases, because a `^<major>.<minor>.<patch>` requirement covers every
   later release in that major. Raise a requirement's lower bound when the dependent
   crate starts using an API or relying on behavior added in a later minor or patch
   release of that major (for example `<major>.1.0` or `<major>.1.1`), including
   security invariants; otherwise a downstream lockfile that still holds the older
   version satisfies the range and fails to compile. On a major release, move every
   requirement to the new version.
3. Create the release entry in `CHANGELOG.md` using the workspace version and release
   date. Include at least one concise bullet describing the user-visible change:

   ```md
   ## [1.0.1] - 2026-11-10

   ### Fixed

   - Describe the release.
   ```

   Keep `## [Unreleased]` at the top for changes that are not yet released.

4. Refresh `Cargo.lock` and verify the version is consistent:

   ```bash
   cargo check --workspace --all-targets
   cargo metadata --no-deps --format-version 1 \
     | jq -r '.packages[] | select(.name == "krusty-kms") | .version'
   ```

5. Run the release preflight locally. It matches the workflow's publishable package set:

   ```bash
   cargo package --locked --workspace \
     --exclude krusty-kms-oracle \
     --exclude krusty-kms-wasm \
     --exclude krusty-kms-cabi \
     --exclude mental-poker \
     --exclude mental-poker-wasm \
     --exclude qb-game
   ```

6. Run the normal checks appropriate to the change, open the release PR, and merge it
   into `main`. Do not publish from the branch or before the PR is merged.

## Publish the merged release

On the merged `main` commit, derive the tag from the root package version and push it:

```bash
git switch main
git pull --ff-only origin main
version="$(cargo metadata --no-deps --format-version 1 \
  | jq -r '.packages[] | select(.name == "krusty-kms") | .version')"
git tag -a "v${version}" -m "Release ${version}"
git push origin "v${version}"
```

Do not pre-create the tag on a release branch. Do not use `--force`.

Open the resulting GitHub Actions run and wait for a designated reviewer to approve
the `crates-io` deployment. An administrator may instead use **Start all waiting jobs**
and record why the review is being bypassed. After approval or an administrator
bypass, the workflow verifies the tag and packages, authenticates with OIDC, publishes
the crates in dependency order, waits for each to appear on crates.io, and revokes the
token. A separate `github-release` job then creates the GitHub Release
`Krusty <version>` on the tag. Its notes are that version's `CHANGELOG.md` section, with
repository-relative links pinned to the tag (`.github/scripts/release-notes.sh`). The
release is marked Latest only when its tag is the highest `v*` tag. The job holds no
crates.io token and needs only `contents: write`.

## Verify and recover

The release is complete only when the `Publish to crates.io` workflow is successful, the
log reports each crate as visible on crates.io, and the GitHub Release for the tag exists.

```bash
gh run list --workflow publish.yml --limit 5
gh run view <run-id> --log-failed
```

If a run is interrupted or fails after some crates were published, rerun the **same**
workflow run. `.github/scripts/publish-crate.sh` checks the exact crate version first,
so already-published crates are skipped and the remaining crates continue in dependency
order.
The `github-release` job also skips a published release that already exists, so rerunning
it alone (for example after a transient GitHub API error) is safe. It does not see draft
releases; delete a stray draft on the tag before rerunning. The `publish` job builds the
same notes before authenticating, so a bad changelog section fails before any crate is
published. If the job still fails for a non-transient reason after the crates are out,
a maintainer creates the release by hand from the same notes, run from a checkout of
the tag (`git checkout v<version>`) so the changelog and script match what was released:

```bash
bash .github/scripts/release-notes.sh <version> v<version> > notes.md
gh release create v<version> --verify-tag --title "Krusty <version>" --notes-file notes.md
```

Pass `--latest=false` when the tag is not the highest `vX.Y.Z` tag.

If the failure requires changing source, package metadata, or the workflow, do not reuse
the existing tag. Make the fix on a new branch, increment the patch version, merge it,
and create a new tag. Crates.io releases and Git tags are immutable.

If a tag is cancelled before publishing, keep the tag intact. The next release PR must
reconcile the workspace version with the latest published crate version; the CI release
version check permits only that downward reconciliation, never another upward version
bump from an unpublished base.
