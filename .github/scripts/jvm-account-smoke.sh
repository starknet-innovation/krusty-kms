#!/usr/bin/env bash
# Build the JNI bridge against a freshly built libkms and run it. Linux only.
#   1. Account lifecycle and Starknet L1 smoke tests through the public Java API, under
#      -Xcheck:jni; any JNI warning fails the run.
#   2. Negative check: a bridge compiled for another ABI major must refuse to load.
# Usage: .github/scripts/jvm-account-smoke.sh   (from anywhere in the repo)
set -euo pipefail

: "${JAVA_HOME:?JAVA_HOME must point at a JDK}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
jvm="$root/packages/kms-jvm"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

cargo build --locked -p krusty-kms-cabi --manifest-path "$root/Cargo.toml"
libdir="${CARGO_TARGET_DIR:-$root/target}/debug"

build_bridge() { # <dir with kms_jni.c and its headers> <output .so>
  cc -shared -fPIC -Wall -Wextra -Werror \
    -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" \
    "$1/kms_jni.c" -L"$libdir" -lkms -o "$2"
}

run_smoke() { # <dir holding libkms_jni.so> [class, default AccountLifecycleSmoke]
  LD_LIBRARY_PATH="$libdir" java -Xcheck:jni -Djava.library.path="$1" \
    -cp "$out/classes" "${2:-AccountLifecycleSmoke}"
}

javac -d "$out/classes" \
  "$jvm"/src/main/java/io/krustykms/*.java \
  "$jvm/src/test/java/AccountLifecycleSmoke.java" \
  "$jvm/src/test/java/L1Smoke.java"

mkdir "$out/ok"
build_bridge "$jvm/src/main/c" "$out/ok/libkms_jni.so"
run_smoke "$out/ok" 2>&1 | tee "$out/smoke.log"
run_smoke "$out/ok" L1Smoke 2>&1 | tee -a "$out/smoke.log"
if grep -q "WARNING in native method" "$out/smoke.log"; then
  echo "-Xcheck:jni reported warnings" >&2
  exit 1
fi

# Same sources, but kms.h claims the next ABI major: loading must fail.
# The sources are copied because kms_jni.c includes "kms.h" from its own directory.
mkdir "$out/mismatch" "$out/mismatch-src"
cp "$jvm"/src/main/c/* "$out/mismatch-src/"
major="$(sed -n 's/^#define KMS_ABI_VERSION_MAJOR \([0-9][0-9]*\)$/\1/p' "$jvm/src/main/c/kms.h")"
[ -n "$major" ] || { echo "could not read KMS_ABI_VERSION_MAJOR" >&2; exit 1; }
sed -i "s/^#define KMS_ABI_VERSION_MAJOR .*/#define KMS_ABI_VERSION_MAJOR $((major + 1))/" \
  "$out/mismatch-src/kms.h"
build_bridge "$out/mismatch-src" "$out/mismatch/libkms_jni.so"
if run_smoke "$out/mismatch" >"$out/mismatch.log" 2>&1; then
  echo "a bridge built for another ABI major loaded" >&2
  exit 1
fi
if ! grep -q "UnsatisfiedLinkError: libkms ABI major" "$out/mismatch.log"; then
  echo "mismatched bridge failed for an unexpected reason:" >&2
  cat "$out/mismatch.log" >&2
  exit 1
fi
echo "ABI major mismatch is rejected: ok"
