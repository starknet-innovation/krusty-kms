# Post-quantum account signers

Status: proposed for the next 4.x minor. Tracks
[starknet-innovation/bramble#1139](https://github.com/starknet-innovation/bramble/issues/1139).

## Context

Bramble is adding a post-quantum Starknet account (bramble#1058). Its contract
stores a scheme id and a post-quantum public key next to the Stark key and, in
hybrid mode, needs both signatures on every transaction. Krusty owns Bramble's
wallet cryptography, so key derivation and signing for both schemes live here:

- **1, SLH-DSA-BLAKE2s-128s.** FIPS 205's SLH-DSA-128s parameters with every
  hash built from BLAKE2s-256, because SHAKE costs too much gas to verify on
  Starknet today. Not FIPS 205 conformant; it needs cryptographic review
  before mainnet use.
- **2, Falcon-512** with the standard SHAKE-256 hash-to-point.

## Design

### Keys

Each scheme's key for account `i` comes from the BIP-39 seed through
SLIP-0021, never from the Stark key:

```text
K = SLIP-0021 node m/"Starknet post-quantum account"/<scheme label>/u32be(i)
SLH-DSA:  SK.seed || SK.prf || PK.seed = HMAC-SHA512(K, "SLH-DSA-BLAKE2s-128s keygen")[0..48]
Falcon:   keygen seed  = HMAC-SHA512(K, "Falcon-512 keygen")[0..32]
          signing seed = HMAC-SHA512(K, "Falcon-512 signing")[0..32]
```

The scheme label is in the path, so moving an account to another scheme never
reuses key material, and a restore re-derives the key from the scheme id the
contract stores. This mapping is a compatibility contract: changing it for
valid inputs is **Breaking**.

### Encoding

Both signers return felts in exactly the layout the contract verifies; the
account's `[version, scheme, ...]` header is the caller's.

- SLH-DSA signs the hash's 32 big-endian bytes through the pure interface
  with an empty context. Every 16-byte string is one little-endian felt:
  2-felt public key, 491-felt signature.
- Falcon signs the hash's 32 little-endian bytes, as the contract absorbs it.
  Public key: `NTT(h)` packed nine base-q digits per 128-bit half (29 felts).
  Signature: packed `s1`, the 40-byte nonce as two 20-byte felts, and packed
  `s1·h` (60 felts), a product the contract checks with two NTTs instead of
  multiplying. The NTT uses tprest/falcon.py's evaluation order (the contract's).

### Signing

- SLH-DSA is deterministic (`opt_rand = PK.seed`).
- Falcon uses Thomas Pornin's `fn-dsa` 0.4.0. Key generation reads one
  32-byte seed from `SHAKE-256("Falcon-512 keygen randomness" || keygen seed)`
  and is deterministic from it. Signing goes through `sign_falcon`, which a
  small Krusty-owned patch adds to `fn-dsa-sign` (see below): original Falcon
  with the hash-to-point `SHAKE-256(nonce || message)`, the nonce and the
  sampler seed drawn separately from
  `SHAKE-256("Falcon-512 signing randomness" || signing seed || hash)` (hash
  as 32 big-endian bytes). Signing is therefore deterministic too. Every
  Falcon signature is verified as the contract would before it is returned.

### Dependencies

- `fn-dsa-{comm,kgen,sign}` `=0.4.0` (Thomas Pornin), Unlicense (added to
  `deny.toml`), behind `krusty-kms`'s off-by-default `pq-falcon` feature.
  Pinned exactly because the derived keys must not move. Upstream signs only
  the FIPS 206 draft construction (a 64-byte `mu`, little-endian words), which
  the contract does not verify, and its signing core is private. So the
  workspace vendors `fn-dsa-sign` in `vendor/fn-dsa-sign` and points
  `[patch.crates-io]` at it. The patch adds `SigningKey::sign_falcon` and
  passes the message representative into the unchanged signing core; it does
  not touch the sampler, keygen or arithmetic. `PATCH.md` there holds the
  exact diff against the crates.io sources and every file's SHA-256, and
  `crates/kms/tests/vendored_fn_dsa_sign.rs` checks them and that reversing
  the diff restores the upstream hashes. Upstream's own tests,
  including its Falcon-512 KAT, pass on the patched crate.
  A crates.io build of `krusty-kms` does not get the patch, which is why
  Falcon key generation and signing sit behind `pq-falcon`, a workspace-only
  feature (verification does not need it). Default builds and docs.rs leave
  it off; a crates.io consumer who turns it on must add the same
  `[patch.crates-io]` (instructions in `PATCH.md`). The WASM crate, which is
  built here and published to npm, turns it on, and CI tests and lints it.
  `tide-fn-dsa`, a fork with the original Falcon profile, was considered and
  rejected: it changes far more of the signing and key-generation code.
- `shake` 0.1 (RustCrypto, the SHAKE half of `sha3` 0.12, which no longer
  ships it) with `zeroize`; no new duplicate crates.
- `blake2` 0.11 with `zeroize`; `blake2` 0.10 stays in the graph through
  starknet-types-core and starknet-rust-crypto, so `deny.toml` skips it.

### Timing and memory

Falcon key generation uses integer and fixed-point arithmetic. Signing uses
integer-emulated floating point on `wasm32` (Bramble's build) and SSE2/NEON
doubles on `x86_64`/`aarch64`, which `fn-dsa` treats as constant-time. Both
are best effort; a compiler or WASM engine can add secret-dependent branches.
The WASM build reproduces the native vectors byte for byte.
Secrets (`K`, seeds, the encoded Falcon key) live in `Zeroizing` buffers;
SLH-DSA hashes over secrets run on BLAKE2s cores that wipe on drop, because
the `Blake2s256` wrapper does not promise it.

### WASM

`pqPublicKey(mnemonic, scheme, accountIndex, passphrase?)`,
`signPqHash(mnemonic, scheme, accountIndex, msgHash, passphrase?)` and
`verifyPqHash(scheme, publicKey, msgHash, signature)`. Numbers are exact
integers. `verifyPqHash` borrows the JS arrays and checks lengths in JS before
copying. A wrong length, an over-long string or text that is not a felt
returns `false`; a key or signature that is not an array of strings, an
unknown scheme id or an invalid message hash throws. Both `signPqHash` and
`verifyPqHash` also check the message hash's length in JS before copying it,
so an over-long or non-string hash throws without being copied into WASM.

### File-size baseline

`pq_account/slh.rs` (424 lines) passes the 350-line soft limit and is added
to `file-size-baseline.json`; it stays under the 500-line limit for new files.
It is FIPS 205's algorithms in order (WOTS+, XMSS, hypertree, FORS), which
read best together. The vendored crate is outside `crates/` and not counted.

## Verification

- SLH-DSA vectors equal the Python reference in Bramble's `research/pq-accounts`
  and `@noble/post-quantum` 0.7.1 (its SLH-DSA core with BLAKE2s), byte for byte.
- Falcon vectors verify under tprest/falcon.py's own hash-to-point and NTT,
  and, re-encoded as standard Falcon-512 bytes, under `@noble/post-quantum`
  0.7.1's `falcon512padded`. The Rust verifier accepts the contract
  verifier's own falcon.py fixture.
- Both schemes' vectors pass the account contract's Cairo verifiers and a
  PQ-only account's `__validate__` (snforge), and tampered ones are refused.
- The WASM build reproduces every vector byte for byte.
- `tools/pq-account-vectors.py` regenerates and re-checks the vectors.

## Not in this note

The account contract, mainnet declaration, the cryptographic review of the
BLAKE2s instantiation and the contract audit are tracked in Bramble.
