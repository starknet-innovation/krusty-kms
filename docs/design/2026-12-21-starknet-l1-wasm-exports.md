# Starknet L1 keys and authorizations in WASM

`l1_account` gives a wallet its Starknet L1 keys, addresses and transaction
authorizations, but only to a Rust caller. The browser extension is the first
wallet to need them, and it consumes Krusty as the npm package. This note adds
the four exports the [signer design](2026-12-09-starknet-l1-signers.md) named
and deferred (#323): `l1PublicKey`, `l1Address`, `authorizeL1Transaction` and
`verifyL1Authorization`.

Each is the corresponding Rust function with its inputs checked at the
boundary. They follow `pqPublicKey`, `signPqHash` and `verifyPqHash`:

- **Scheme.** A number, the scheme's tag on the wire (1 to 4), read as an
  exact integer so that `257` is refused and does not wrap to `1`.
- **Bytes.** A public key, an address, a transaction hash and an authorization
  cross as `0x` followed by lowercase hex, the form the node's JSON-RPC API
  uses. Upper case, a missing prefix and a wrong length are refused. A string's
  length is checked in JS before it is copied into WASM, so an over-long
  string costs four characters at most.
- **Secrets.** The mnemonic and passphrase are owned strings, wiped when the
  call returns, with the limits the crate documentation gives for any secret
  that crosses from JS. An authorization is public.
- **Verification.** `verifyL1Authorization` returns `false` for an invalid
  signature and for a malformed authorization whose tag is known or cannot be read, and throws
  for a value that is not a string, a tag no scheme has, a hash that is not
  32 bytes, or a hash suite that cannot be set up. This is `l1_verify_tx`'s own split between "not valid" and
  "cannot judge". The tag is read first, from the four characters that hold
  it, whatever follows them. A string longer than any authorization of
  this build is then refused without being copied in. So a scheme added
  later, with a longer authorization, makes an older build throw and never
  answer `false`.
- **Errors.** An unknown tag is reported as `Unknown Starknet L1 scheme tag
  <n>`, not through `KmsError::InvalidDerivationPath`, whose name fits a wire
  tag poorly.

An authorization goes out as one hex string of up to 34,244 characters, not as
a `Uint8Array`. The caller puts it in a JSON-RPC request as text, and one form
for every byte string leaves no choice to get wrong.

## What is not here

- The transaction body. `l1_transaction` (`encode`, `decode`, `tx_hash`) has
  no WASM export yet, so a browser caller must still get the 32-byte hash it
  signs from elsewhere. That export needs a JSON shape for a body and a policy
  and comes as its own change.
- The seed forms (`l1_public_key_from_seed`, `l1_authorize_tx_from_seed`). The
  extension holds a mnemonic. They can be added when a caller needs them.
- The C ABI and the mobile wrappers (#324), and signing-time measurements
  (#326).

## Verification

`crates/kms/tests/fixtures/l1_account_mnemonic_vectors.json` records, under
each of the four schemes, two accounts of the BIP-39 test mnemonic (one under
a passphrase) with the SHA-256 of the authorization of one hash. The values
come from the native build; the keys are among those the derivation tests
hold to other implementations. A native test and a WASM test replay the same
file: on these eight cases the WASM build derives the same keys and addresses
and signs the same bytes as the native one.

The reference vectors (`l1_account_vectors.json`) and the ACVP vectors start
from a key-generation seed, which no export takes, so the WASM build does not
replay them. They hold the native build, and the eight cases tie the WASM build to
it.

The WASM tests also cover what the boundary adds: scheme tags and account
indices that are out of range or would wrap, keys and hashes that are not 32
bytes of lowercase hex (among them a string of the right length in characters
but not in bytes), malformed authorizations, and an unknown tag at several
lengths, each handled as the list above says.

The export freeze (`.github/guardrails/wasm-exports.txt`) grows by the four
functions. No published Rust API and no production dependency changes; `sha2`
becomes a development dependency of the WASM crate for the test's digest.
