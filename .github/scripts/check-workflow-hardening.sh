#!/usr/bin/env bash
# Enforce baseline security hardening invariants across GitHub workflows.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
checker="$repo_root/.github/scripts/check-workflow-hardening.rb"

if [[ $# -eq 0 ]]; then
  cd "$repo_root"
fi

exec ruby "$checker" "$@"
