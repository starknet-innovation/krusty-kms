# krusty-kms (Dart)

Dart wrapper for the Krusty KMS C ABI.

This package loads `libkms` from:
- `KMS_LIB_PATH` env var (preferred), or
- `VOLTAIRE_LIB_PATH` env var (legacy compatibility).

## Starknet L1

`Kms.instance` exposes the [L1 wallet methods](../../docs/l1-wallets.md)
through `L1Wallet` with native ABI 3.1. Use `Uint8List` for byte strings,
`String` for UTF-8 inputs and `null` for an absent passphrase or signer.
Run signing on a worker isolate. Native temporary inputs are wiped. Dart
strings and runtime copies may remain in memory.

To verify the minimum runtime, run `bash tools/check.sh dart-min` from the
Krusty root with Dart 3.0.0 on the path. A separate consumer pins ffi 2.1.0
and checks all four public addresses against the local shared library.
The analyzer and full test suite use the current Dart SDK.
