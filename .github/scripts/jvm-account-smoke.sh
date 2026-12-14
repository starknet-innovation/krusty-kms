#!/usr/bin/env bash
# Build the JNI bridge against a freshly built libkms and run the account
# lifecycle smoke test through the public Java API. Linux only.
# Usage: .github/scripts/jvm-account-smoke.sh   (from the repository root)
set -euo pipefail

: "${JAVA_HOME:?JAVA_HOME must point at a JDK}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
jvm="$root/packages/kms-jvm"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

cargo build --locked -p krusty-kms-cabi --manifest-path "$root/Cargo.toml"
libdir="$root/target/debug"

cc -shared -fPIC -Wall -Wextra -Werror \
  -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" -I"$jvm/src/main/c" \
  "$jvm/src/main/c/kms_jni.c" -L"$libdir" -lkms -o "$out/libkms_jni.so"

javac -d "$out/classes" \
  "$jvm"/src/main/java/io/krustykms/*.java \
  "$jvm/src/test/java/AccountLifecycleSmoke.java"

LD_LIBRARY_PATH="$libdir" java -Xcheck:jni -Djava.library.path="$out" \
  -cp "$out/classes" AccountLifecycleSmoke
