# Starknet L1 keys and authorizations in the C ABI

The mobile wallets reach Krusty through `libkms` and its wrappers. `l1_account`
has no C function yet (#324). This note adds five, the same four operations
the WASM build exports (see
[2026-12-21-starknet-l1-wasm-exports.md](2026-12-21-starknet-l1-wasm-exports.md))
and one that sizes a buffer:

```c
int32_t kms_l1_authorization_len(uint8_t scheme_tag, size_t* out_len);
int32_t kms_l1_public_key(const char* mnemonic, uint8_t scheme_tag, uint32_t account_index, const char* passphrase, uint8_t out[32]);
int32_t kms_l1_address(uint8_t scheme_tag, const uint8_t public_key[32], uint8_t out[32]);
int32_t kms_l1_authorize_tx(const char* mnemonic, uint8_t scheme_tag, uint32_t account_index, const char* passphrase, const uint8_t tx_hash[32], uint8_t* out, size_t out_len, size_t* out_written);
int32_t kms_l1_verify_tx(const uint8_t* authorization, size_t authorization_len, const uint8_t tx_hash[32], uint8_t* out_valid);
```

- **Scheme.** Its tag on the wire, 1 to 4, as in the WASM exports. A tag no
  scheme has is `KMS_ERR_INVALID_INPUT`.
- **Bytes.** Raw bytes, not hex: a C caller has buffers. A public key, an
  address and a transaction hash are 32 bytes.
- **Signing costs one signature.** The usual two-call pattern would sign
  twice, and a signature under a 128s scheme is the slow operation of this
  module (its time on a phone is not measured yet, #326). `kms_l1_authorize_tx` checks the buffer before it signs: with `out`
  NULL or `out_len` too small it writes the length and signs nothing. That
  answer does not say the mnemonic or the account index is valid: neither is
  checked before signing. NULL and text that is not UTF-8 are refused in
  every call.
  `kms_l1_authorization_len` gives the same length without a mnemonic.
- **Verification.** `kms_l1_verify_tx` returns `KMS_OK` and writes 1 or 0. 0 is
  for an invalid signature and for a malformed authorization of a known
  scheme, an empty one included (NULL is accepted with length 0). Only the
  tag is read from an input longer than any authorization. A first byte that is the tag of no scheme is
  `KMS_ERR_INVALID_INPUT`, whatever follows: this is `l1_verify_tx`'s split
  between "not valid" and "cannot judge".
- **Secrets.** The mnemonic and passphrase are read in place from the caller's
  memory, as the other derivation functions read them. A NULL or empty
  passphrase is none. Nothing secret is written out: a public key and an
  authorization are public.
- **Errors.** A failed derivation is `KMS_ERR_CRYPTO`, as for the other
  derivation functions: an invalid mnemonic, or an account index of 2^31 or
  more. Text that is not UTF-8 is `KMS_ERR_INVALID_INPUT`.

The ABI minor version goes from 0 to 1: the change only adds functions. The
Dart bindings look up every symbol when they load, so they now require 3.1 or
later and say so, where an older library would fail on a missing symbol. The
Swift package and the JNI bridge check the major only.

## Wrappers

- **Swift.** `L1Scheme` and `Kms.l1PublicKey`, `l1Address`, `l1AuthorizeTx`
  and `l1VerifyTx`.
- **Dart.** `Kms.l1PublicKey`, `l1Address`, `l1AuthorizeTx` and `l1VerifyTx`,
  with the scheme as its tag. A tag outside 0 to 255 or an index outside 0 to
  2^31 - 1 is refused in Dart: `dart:ffi` would truncate it. The FFI surface check requires a Dart binding
  for every function of `kms.h`.
- **JVM.** Not in this change. The JNI bridge and the Kotlin functions are a
  follow-up.

The wrappers return `false` for an empty authorization themselves, so that no
zero-length buffer crosses the boundary. A wrong-length key or hash is refused
before the call.

## What is not here

- The transaction body and the signed transaction. They wait for the shape of
  a body to settle in the WASM exports.
- The seed forms.

## Verification

The Rust tests of the C ABI replay
`crates/kms/tests/fixtures/l1_account_mnemonic_vectors.json`: the eight cases
give the same keys, addresses and authorization digests as the native and
WASM builds. They also cover the sizing calls (which must not sign, shown by
passing an invalid mnemonic), the edges of the output buffer, unknown tags,
NULL pointers, an account index of 2^31, text that is not UTF-8, and the
split between an invalid authorization and one that cannot be judged.

The Dart tests replay the keys and addresses of the eight cases, and sign and
verify under the two 128f schemes; they do not compare the authorization
digests. Dart is not installed where this change was written: CI is the first
run of the Dart code.

The Swift wrapper was built against the library and run over the same eight
cases by hand. The package has no test target.
