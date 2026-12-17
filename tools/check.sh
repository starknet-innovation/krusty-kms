#!/usr/bin/env bash
# Canonical local validation entrypoint. Keep the commands here aligned with
# .github/workflows/rust.yml so contributors and agents exercise the same paths.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

usage() {
  cat <<'EOF'
Usage: bash tools/check.sh <mode>

Modes:
  quick       Formatting plus fast maintainability guardrails
  rust        Formatting, Clippy, examples, and native Rust tests
  wasm        WASM boundary tests and generated TypeScript declaration check
  all         rust + guardrails + wasm (standard pre-handoff check)
  fmt         Check Rust formatting
  lint        Run the workspace and NATS-feature Clippy checks
  lint-complexity
              Run the workspace and NATS-feature Clippy cognitive-complexity checks
  examples    Check the maintained examples
  test        Run native workspace and NATS-feature tests
  guardrails  Run fast local maintainability fitness checks
  audit       Check dependency advisories and the temporary audit exceptions
  wrapper-lib Build the optimized C ABI for wrapper checks
  jvm         Test Kotlin against the optimized C ABI with JNI diagnostics
  swift       Test Swift against the optimized C ABI on macOS
  dart-min    Test a consumer with Dart 3.0 and the minimum supported ffi
  l1-devnet   Submit signed L1 transactions to a local SPQ_DEVNET binary
  memory      Inspect native + WASM mnemonic memory with a no-scrub control
  memory-native
              Inspect optimized native mnemonic memory
  memory-wasm Inspect optimized WASM mnemonic memory under Node
  help        Show this message

The WASM crate is deliberately excluded from native cargo tests and is tested
only through the wasm mode.
EOF
}

run() {
  printf '\n==> %s\n' "$*"
  "$@"
}

check_fmt() {
  run cargo fmt --all -- --check
}

check_lint_with() {
  local lint_args=("$@")
  run cargo clippy --workspace --all-targets --locked -- -D warnings "${lint_args[@]}"
  run cargo clippy -p krusty-kms-client --all-targets --features nats --locked -- -D warnings "${lint_args[@]}"
  run cargo clippy -p krusty-kms --all-targets --no-default-features --features pq-falcon-keys --locked -- -D warnings "${lint_args[@]}"
  run cargo clippy -p krusty-kms --all-targets --features pq-falcon --locked -- -D warnings "${lint_args[@]}"
}

check_lint() {
  check_lint_with
}

check_cognitive_lint() {
  check_lint_with -D clippy::cognitive_complexity
}

check_examples() {
  run cargo check -p krusty-kms --examples --locked
  run cargo check -p krusty-kms-sdk --examples --locked
}

check_tests() {
  run cargo test --workspace --locked --exclude krusty-kms-wasm
  run cargo test -p krusty-kms-client --locked --features nats
  # `pq-falcon-keys` must build from crates.io, where the workspace's patched
  # fn-dsa-sign is absent: it must never pull fn-dsa-sign in.
  local keys_tree
  keys_tree="$(cargo tree -p krusty-kms --locked --no-default-features --features pq-falcon-keys -e normal --prefix none)"
  if grep -q '^fn-dsa-sign ' <<<"$keys_tree"; then
    echo "pq-falcon-keys pulls in fn-dsa-sign" >&2
    exit 1
  fi
  run cargo test -p krusty-kms --locked --no-default-features --features pq-falcon-keys --lib pq_account
  run cargo test -p krusty-kms --locked --features pq-falcon
}

check_audit() {
  # The exception in .cargo/audit.toml only applies while chrono is unused.
  local dependency_tree
  dependency_tree="$(cargo tree --locked --workspace --all-features --target all --prefix none --format '{p}')"
  if grep -q '^chrono v' <<< "$dependency_tree"; then
    echo 'chrono is reachable in the workspace dependency graph. Remove the RUSTSEC-2026-0543 exception or disable the dependency.' >&2
    exit 1
  fi
  # The RUSTSEC-2026-0620 exception (.cargo/audit.toml, deny.toml) only applies
  # while the lockfile has a single curve25519-dalek 4.x (whose affected backend
  # needs nightly) reached solely through nkeys -> ed25519-dalek.
  local dalek_versions dalek_dependents ed25519_dependents
  dalek_versions="$(grep '^curve25519-dalek v' <<< "$dependency_tree" | awk '{print $2}' | sort -u | paste -sd, - || true)"
  if [[ ! "$dalek_versions" =~ ^v4\.[0-9.]+$ ]]; then
    printf 'RUSTSEC-2026-0620 exception expects exactly one curve25519-dalek 4.x, found: %s\n' "${dalek_versions:-none}" >&2
    echo 'Update or remove the exception in .cargo/audit.toml and deny.toml (see docs/supply-chain.md).' >&2
    exit 1
  fi
  if ! dalek_dependents="$(dependents_of curve25519-dalek)" \
    || ! ed25519_dependents="$(dependents_of ed25519-dalek)" \
    || [[ "$dalek_dependents" != 'ed25519-dalek' || "$ed25519_dependents" != 'nkeys' ]]; then
    echo 'curve25519-dalek is no longer reached only through nkeys -> ed25519-dalek.' >&2
    echo 'Review RUSTSEC-2026-0620 and update or remove its exception in .cargo/audit.toml and deny.toml.' >&2
    exit 1
  fi
  run cargo audit --deny warnings
}

# Print the sorted, unique names of the crates that directly depend on $1. Fails,
# with cargo's error on stderr, when $1 is absent or has more than one version.
dependents_of() {
  local tree
  tree="$(cargo tree --locked --workspace --all-features --target all -e normal,build,dev \
    --invert "$1" --depth 1 --prefix none --format '{p}')" || return 1
  tail -n +2 <<< "$tree" | awk '{print $1}' | sort -u | paste -sd, -
}

check_guardrails() {
  if ((BASH_VERSINFO[0] < 4)); then
    echo "guardrails need bash >= 4 (e.g. brew install bash)" >&2
    exit 1
  fi

  local scripts=(
    .github/scripts/check-file-size-ratchet.sh
    .github/scripts/check-dependency-layers.sh
    .github/scripts/check-unsafe-allowlist.sh
    .github/scripts/check-secret-hygiene.sh
    .github/scripts/check-ffi-surface.sh
    .github/scripts/check-wasm-exports.sh
  )

  local script
  for script in "${scripts[@]}"; do
    run bash "$script"
  done

  run python3 .github/scripts/check-code-complexity.py
}

# The `wasm-bindgen` version Cargo.lock resolves; wasm-pack needs a CLI of
# exactly that version.
locked_wasm_bindgen_version() {
  awk '
    /^name = "wasm-bindgen"$/ { want = 1; next }
    want && /^version = / { gsub(/^version = "|"$/, ""); print; exit }
  ' Cargo.lock
}

check_wasm() {
  # With a wasm-bindgen CLI of the locked version on PATH (built from
  # crates.io by .github/scripts/install-wasm-bindgen-cli.sh), forbid
  # wasm-pack from downloading any tool. CI always installs it first;
  # locally, fall back to wasm-pack's own download so the mode keeps working
  # out of the box, including right after a lockfile bump.
  local wanted installed=""
  wanted="$(locked_wasm_bindgen_version)"
  if command -v wasm-bindgen >/dev/null 2>&1; then
    installed="$(wasm-bindgen --version 2>/dev/null | awk '{ print $2 }')"
  fi
  if [[ -n "$installed" && "$installed" == "$wanted" ]]; then
    run wasm-pack test --node --mode no-install crates/wasm
    run wasm-pack build crates/wasm --target web --scope starknetfoundation \
      --out-dir pkg --mode no-install
  elif [[ -n "${CI:-}" ]]; then
    echo "wasm-bindgen ${wanted} is not on PATH (found '${installed:-none}');" >&2
    echo "run bash .github/scripts/install-wasm-bindgen-cli.sh first" >&2
    exit 1
  else
    echo "note: wasm-bindgen ${wanted} is not on PATH (found '${installed:-none}'), so" >&2
    echo "      wasm-pack will download a prebuilt one; run" >&2
    echo "      bash .github/scripts/install-wasm-bindgen-cli.sh to build it from crates.io" >&2
    run wasm-pack test --node crates/wasm
    run wasm-pack build crates/wasm --target web --scope starknetfoundation --out-dir pkg
  fi
  run npm ci --prefix cross-tests
  check_wasm_package
  run npm run verify:pqb-wasm --prefix cross-tests
}

# Resolve the same scoped package as a browser wallet. A relative import of
# pkg/*.js could pass even if npm omitted the types or WebAssembly binary.
check_wasm_package() (
  local consumer
  consumer="$(mktemp -d)"
  trap 'rm -rf "$consumer"' EXIT
  run npm pack ./crates/wasm/pkg --ignore-scripts --pack-destination "$consumer"
  printf '%s\n' '{"private":true,"type":"module"}' > "$consumer/package.json"
  run npm install --prefix "$consumer" --offline --ignore-scripts --no-audit --no-fund \
    --no-save --package-lock=false "$consumer"/*.tgz
  cp cross-tests/consumer/verify-l1-wasm{.mjs,-types.ts} "$consumer/"
  cp crates/kms/tests/fixtures/l1_{wallet,request,definition,devnet}_vectors.json "$consumer/"
  run npm run check:wasm-types --prefix cross-tests -- "$consumer/verify-l1-wasm-types.ts"
  run node "$consumer/verify-l1-wasm.mjs"
)

check_wrapper_lib() {
  run cargo build --locked --release -p krusty-kms-cabi
}

check_swift() {
  check_wrapper_lib
  local libdir
  libdir="$(cd "${CARGO_TARGET_DIR:-$root/target}/release" && pwd)"
  run swift test --package-path packages/kms-swift -Xlinker "-L$libdir" \
    -Xlinker -rpath -Xlinker "$libdir"
}

check_jvm() (
  : "${JAVA_HOME:?JAVA_HOME must point at a JDK}"
  check_wrapper_lib
  local libdir platform extension mode
  libdir="$(cd "${CARGO_TARGET_DIR:-$root/target}/release" && pwd)"
  case "$(uname -s)" in
    Darwin) platform=darwin; extension=dylib; mode=-dynamiclib ;;
    Linux) platform=linux; extension=so; mode=-shared ;;
    *) echo "The JNI runtime test needs macOS or Linux" >&2; return 1 ;;
  esac
  KMS_JNI_DIR="$(mktemp -d)"
  export KMS_JNI_DIR
  trap 'rm -rf "$KMS_JNI_DIR"' EXIT
  run cc "$mode" -fPIC -Wall -Wextra -Werror \
    -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$platform" \
    packages/kms-jvm/src/main/c/kms_jni.c -L"$libdir" -Wl,-rpath,"$libdir" -lkms \
    -o "$KMS_JNI_DIR/libkms_jni.$extension"
  run gradle --no-daemon --project-dir packages/kms-jvm test --tests io.krustykms.L1Test \
    --rerun-tasks 2>&1 | tee "$KMS_JNI_DIR/test.log"
  local report=packages/kms-jvm/build/test-results/test/TEST-io.krustykms.L1Test.xml
  if grep -q 'WARNING in native method' "$KMS_JNI_DIR/test.log" "$report"; then
    echo "JNI diagnostics reported a warning" >&2
    return 1
  fi
  python3 - "$report" <<'PYTHON'
import sys
from xml.etree import ElementTree

suite = ElementTree.parse(sys.argv[1]).getroot()
if int(suite.attrib["tests"]) < 1 or any(
    int(suite.attrib[field]) for field in ("skipped", "failures", "errors")
):
    sys.exit("The Kotlin L1 tests must all run and pass")
PYTHON
)

# Dart's development tools need a newer SDK than the library. Resolve the
# runtime dependencies in a separate consumer so the declared minimum is real.
check_dart_min() (
  check_wrapper_lib
  local libdir consumer
  libdir="$(cd "${CARGO_TARGET_DIR:-$root/target}/release" && pwd)"
  case "$(uname -s)" in
    Darwin) export KMS_LIB_PATH="$libdir/libkms.dylib" ;;
    Linux) export KMS_LIB_PATH="$libdir/libkms.so" ;;
    *) echo "The Dart runtime test needs macOS or Linux" >&2; return 1 ;;
  esac
  consumer="$(mktemp -d)"
  trap 'rm -rf "$consumer"' EXIT
  cd "$consumer"
  ln -s "$root/packages/kms-dart" kms
  cat > pubspec.yaml <<'YAML'
name: wallet_consumer
environment:
  sdk: '>=3.0.0 <4.0.0'
dependencies:
  ffi: 2.1.0
  krusty_kms:
    path: kms
YAML
  cp kms/test/support/l1_consumer.dart .
  run dart pub get
  run dart l1_consumer.dart "$root/crates/kms/tests/fixtures/l1_wallet_vectors.json"
)

check_l1_devnet() {
  local devnet="${SPQ_DEVNET:-spq-devnet}"
  local miner="${SPQ_MINER:-spq-miner}"
  if ! command -v "$devnet" >/dev/null || ! command -v "$miner" >/dev/null; then
    echo 'Set SPQ_DEVNET and SPQ_MINER to the public binaries (see docs/l1-wallets.md).' >&2
    return 1
  fi
  : "${SPQ_WATCHTOWER:?Build the public watchtower example (see docs/l1-wallets.md)}"
  cargo build --locked --release -p krusty-kms --example l1_devnet \
    --message-format=json-render-diagnostics |
    python3 -B tools/l1-devnet.py "$devnet" "$miner" "$SPQ_WATCHTOWER"
}

check_rust() {
  check_fmt
  check_lint
  check_examples
  check_tests
}

check_memory() {
  local backend="$1"
  local args=(--backend "$backend" --toolchain "${RUSTUP_TOOLCHAIN:-stable}")
  if [[ -n "${KMS_MEMORY_REPORT_DIR:-}" ]]; then
    args+=(--report-dir "$KMS_MEMORY_REPORT_DIR")
  fi
  run python3 tools/memory-inspection/run.py "${args[@]}"
}

mode="${1:-help}"
if (($# > 1)); then
  usage >&2
  exit 2
fi

case "$mode" in
  quick)
    check_fmt
    check_guardrails
    ;;
  rust)
    check_rust
    ;;
  wasm)
    check_wasm
    ;;
  all)
    check_rust
    check_guardrails
    check_wasm
    ;;
  fmt)
    check_fmt
    ;;
  lint)
    check_lint
    ;;
  lint-complexity)
    check_cognitive_lint
    ;;
  examples)
    check_examples
    ;;
  test)
    check_tests
    ;;
  guardrails)
    check_guardrails
    ;;
  audit)
    check_audit
    ;;
  wrapper-lib)
    check_wrapper_lib
    ;;
  jvm)
    check_jvm
    ;;
  swift)
    check_swift
    ;;
  dart-min)
    check_dart_min
    ;;
  l1-devnet)
    check_l1_devnet
    ;;
  memory)
    check_memory all
    ;;
  memory-native)
    check_memory native
    ;;
  memory-wasm)
    check_memory wasm
    ;;
  help|-h|--help)
    usage
    ;;
  *)
    echo "unknown mode: $mode" >&2
    usage >&2
    exit 2
    ;;
esac
