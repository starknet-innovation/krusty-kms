#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
checker="$repo_root/.github/scripts/check-workflow-hardening.sh"
fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT

expect_failure() {
  local description="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "self-test failed: $description unexpectedly passed" >&2
    exit 1
  fi
}

full_sha="0123456789abcdef0123456789abcdef01234567"

# Valid hardened workflow passes (including reusable workflow call without timeout-minutes).
cat >"$fixture_dir/valid.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@${full_sha}
        with:
          persist-credentials: false
      - env:
          REF: \${{ github.ref }}
        run: echo "\$REF"
  call-reusable:
    uses: org/repo/.github/workflows/reusable.yml@${full_sha}
    permissions:
      contents: read
EOF
"$checker" "$fixture_dir/valid.yml" >/dev/null

# Missing top-level permissions fails.
cat >"$fixture_dir/no-perms.yml" <<EOF
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - run: echo ok
EOF
expect_failure "missing top-level permissions" "$checker" "$fixture_dir/no-perms.yml"

# Top-level write-all permissions fails.
cat >"$fixture_dir/write-all.yml" <<EOF
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - run: echo ok
EOF
expect_failure "top-level permissions: write-all" "$checker" "$fixture_dir/write-all.yml"

# Job-level write-all permissions fails.
cat >"$fixture_dir/job-write-all.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions: write-all
    steps:
      - run: echo ok
EOF
expect_failure "job-level permissions: write-all" "$checker" "$fixture_dir/job-write-all.yml"

# Job-level write-all permissions on a reusable workflow call fails.
cat >"$fixture_dir/reusable-write-all.yml" <<EOF
permissions:
  contents: read
jobs:
  call:
    uses: org/repo/.github/workflows/reusable.yml@${full_sha}
    permissions: write-all
EOF
expect_failure "reusable job permissions: write-all" "$checker" "$fixture_dir/reusable-write-all.yml"

# Missing timeout-minutes fails.
cat >"$fixture_dir/no-timeout.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
EOF
expect_failure "missing timeout-minutes" "$checker" "$fixture_dir/no-timeout.yml"

# Zero timeout-minutes fails.
cat >"$fixture_dir/zero-timeout.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 0
    steps:
      - run: echo ok
EOF
expect_failure "timeout-minutes: 0" "$checker" "$fixture_dir/zero-timeout.yml"

# Non-integer timeout-minutes fails.
cat >"$fixture_dir/string-timeout.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: twenty
    steps:
      - run: echo ok
EOF
expect_failure "non-integer timeout-minutes" "$checker" "$fixture_dir/string-timeout.yml"

# Excessive timeout-minutes fails.
cat >"$fixture_dir/huge-timeout.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 360
    steps:
      - run: echo ok
EOF
expect_failure "timeout-minutes > 120" "$checker" "$fixture_dir/huge-timeout.yml"

# actions/checkout without persist-credentials: false fails.
cat >"$fixture_dir/checkout-default.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@${full_sha}
EOF
expect_failure "checkout missing persist-credentials" "$checker" "$fixture_dir/checkout-default.yml"

# Case-insensitive Actions/Checkout without persist-credentials: false fails.
cat >"$fixture_dir/checkout-mixed-case.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: Actions/Checkout@${full_sha}
EOF
expect_failure "mixed-case Actions/Checkout missing persist-credentials" "$checker" "$fixture_dir/checkout-mixed-case.yml"

# actions/checkout with persist-credentials: true fails.
cat >"$fixture_dir/checkout-true.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@${full_sha}
        with:
          persist-credentials: true
EOF
expect_failure "checkout persist-credentials: true" "$checker" "$fixture_dir/checkout-true.yml"

# Duplicate keys (last-key-wins bypass attempt) fail.
cat >"$fixture_dir/dup-persist.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@${full_sha}
        with:
          persist-credentials: false
          persist-credentials: true
EOF
expect_failure "duplicate persist-credentials key" "$checker" "$fixture_dir/dup-persist.yml"

cat >"$fixture_dir/dup-perms.yml" <<EOF
permissions: read-all
permissions: write-all
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - run: echo ok
EOF
expect_failure "duplicate permissions key" "$checker" "$fixture_dir/dup-perms.yml"

# Direct ${{ ... }} interpolation inside run: fails.
cat >"$fixture_dir/run-interpolation.yml" <<EOF
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - run: echo "\${{ github.event.pull_request.title }}"
EOF
expect_failure "expression interpolation in run:" "$checker" "$fixture_dir/run-interpolation.yml"

# YAML aliases fail closed.
cat >"$fixture_dir/alias.yml" <<EOF
permissions:
  contents: read
defaults_step: &s
  run: echo ok
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - *s
EOF
expect_failure "YAML alias in workflow" "$checker" "$fixture_dir/alias.yml"

# Malformed jobs section fails cleanly (no crash).
cat >"$fixture_dir/bad-jobs.yml" <<EOF
permissions:
  contents: read
jobs: not-a-mapping
EOF
expect_failure "non-mapping jobs" "$checker" "$fixture_dir/bad-jobs.yml"

cat >"$fixture_dir/missing-jobs.yml" <<EOF
permissions:
  contents: read
EOF
expect_failure "missing jobs" "$checker" "$fixture_dir/missing-jobs.yml"

echo "Workflow hardening self-tests passed."
