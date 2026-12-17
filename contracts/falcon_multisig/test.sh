#!/usr/bin/env bash
# Generate the shared wire fixtures from the workspace-only Falcon signer.
set -euo pipefail
cd "$(dirname "$0")"
cargo run --manifest-path ../../Cargo.toml --locked -p krusty-kms \
  --features pq-falcon --example falcon_multisig > vectors.txt
scarb fmt --check
scarb --release build
snforge test --release --gas-report
