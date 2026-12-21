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
  twice, and a signature under a 128s scheme takes a large part of a second on
  a phone. `kms_l1_authorize_tx` checks the buffer before it signs: with `out`
  NULL or `out_len` too small it writes the length and signs nothing.
  `kms_l1_authorization_len` gives the same length without a mnemonic.
- **Verification.** `kms_l1_verify_tx` returns `KMS_OK` and writes 1 or 0. 0 is
  for an invalid signature and for a malformed authorization of a known
  scheme. A first byte that is the tag of no scheme is
  `KMS_ERR_INVALID_INPUT`, whatever follows: this is `l1_verify_tx`'s split
  between "not valid" and "cannot judge".
- **Secrets.** The mnemonic and passphrase are read in place from the caller's
  memory, as the other derivation functions read them. A NULL or empty
  passphrase is none. Nothing secret is written out: a public key and an
  authorization are public.
- **Errors.** A failed derivation, an invalid mnemonic included, is
  `KMS_ERR_CRYPTO`, as for the other derivation functions.

The ABI minor version goes from 0 to 1: the change only adds functions.

## Wrappers

- **Swift.** `L1Scheme` and `Kms.l1PublicKey`, `l1Address`, `l1AuthorizeTx`
  and `l1VerifyTx`.
- **Dart.** `Kms.l1PublicKey`, `l1Address`, `l1AuthorizeTx` and `l1VerifyTx`,
  with the scheme as its tag. The FFI surface check requires a Dart binding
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
passing an invalid mnemonic), unknown tags, NULL pointers, and the split
between an invalid authorization and one that cannot be judged.

The Dart tests replay the keys and addresses of the eight cases, and sign and
verify under the two 128f schemes.

The Swift wrapper was built against the library and run over the same eight
cases by hand. The package has no test target.
