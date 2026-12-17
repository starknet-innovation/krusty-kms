# Starknet L1 transaction signers

This note records the original 128s signer design at the reference
revision `3de81e7`. The [wallet guide](../l1-wallets.md) describes the
current public devnet and the checks required of a wallet.

The original implementation proceeded in eight steps.

1. The SLH-DSA engine moves out of `pq_account` into `crate::slh`, unchanged.
2. The engine takes the parameter set as an input.
3. The engine's address becomes fields with three encodings.
4. The engine takes the hash suite as an input.
5. A key is bound to its hash suite and parameter set.
6. `l1_account`: keys and addresses, for SLH-DSA-SHA2-128s.
7. `l1_account`: signing and verifying.
8. `l1_account`: the SLH-BLAKE2s-128s scheme.

The [128f note](2026-12-14-starknet-l1-128f-signers.md) adds two schemes.
The [transaction design](2026-12-14-starknet-l1-transactions.md) covers the
body and its hash in `l1_transaction`. It takes the network separately.
The [wallet design](2026-12-16-starknet-l1-wallets.md) covers the newer
public format, addressing, native and WASM interfaces and memory
bounds. In that format the action hash commits to the network ID. The
open questions below describe the original revision.

## Context

Starknet L1 is a new network whose transactions carry a hash-based signature
checked by the network itself, not by an account contract. Bramble will sign
for it, and Krusty owns Bramble's wallet cryptography, so key derivation and
signing live here.

Source: the network's reference implementation, the `ledger_core` crate of
[starkware-libs/starknet-l1](https://github.com/starkware-libs/starknet-l1)
(read at commit `3de81e7`). The transaction format is still moving there, so
this note stops at "sign a 32-byte transaction hash".

This is separate from the post-quantum account signers
([2026-12-04](2026-12-04-post-quantum-account-signers.md)). Those keep their
API, keys and encodings. The two share scheme numbers that mean different
things, and two BLAKE2s constructions that are not interchangeable, so nothing
below reuses a `pq_account` id, label or key.

## Schemes

Both are SLH-DSA's construction (FIPS 205 Algorithms 1 to 24) with the 128s
parameters (NIST category 1), pure mode, deterministic. Tag 1 is a FIPS 205
parameter set. Tag 2 runs the same construction on BLAKE2s, which FIPS 205
does not define: it is the network's own, not a standard's.

| Tag | Scheme | Hash | Public key | Signature |
|---|---|---|---|---|
| 1 | SLH-DSA-SHA2-128s | SHA-256 (FIPS 205 §11.2.1) | 32 B | 7,856 B |
| 2 | SLH-BLAKE2s-128s | BLAKE2s-256, the network's own instantiation | 32 B | 7,856 B |

The BLAKE2s instantiation follows FIPS 205's SHAKE one (§11.1) with these
changes. Each function hashes `u32le(8) || tag || inputs` under its own 8-byte
tag (`SLH-F/v0`, `SLH-H/v0`, `SLH-T/v0`, `SLH-P/v0`, `SLH-R/v0`, `SLH-D/v0`).
The address is 20 bytes, five little-endian words: `layer | type << 16`, the
tree's low then high 32 bits, `key pair | (chain or height) << 16`, and the
hash address or tree index. Every output is cut to n = 16 bytes. `H_msg` is
one BLAKE2s digest cut to m = 30 bytes.

## Design

### Keys

The key for account `i` under a scheme comes from the BIP-39 seed through
SLIP-0021, as for the post-quantum account signers, under a new root label:

```text
S    = BIP-39 seed of (mnemonic, passphrase)
K    = SLIP-0021 node m/"Starknet L1 account"/<scheme name>/u32be(i) of S
seed = HMAC-SHA512(K, "<scheme name> keygen")[0..48]
     = SK.seed || SK.prf || PK.seed            (FIPS 205 Algorithm 18)
```

`<scheme name>` is the name in the table, byte for byte. `i` is at most
`0x7fff_ffff`.

- The scheme name is in the path, so no secret is used under two hash
  functions. An address already commits to its scheme
  (below), so one key per scheme costs nothing.
- The network is absent from the path. To recover a key on any Starknet
  L1 network, use the same mnemonic, BIP-39 passphrase, scheme and index.
- The root label differs from `"Starknet post-quantum account"`, so these
  keys share nothing with the post-quantum account keys or the Stark keys of
  the same mnemonic.
- This mapping is a compatibility contract: changing it for valid inputs is
  **Breaking**. It is a wallet convention, not a network rule; it should be
  proposed to the network's authors so other wallets can match it.

### Signing

- Message: the 32-byte transaction hash, as raw bytes (not a felt).
- Context: `SNPQ/TX-AUTHORIZATION/v0`, fixed in Krusty. The signed bytes are
  `0x00 || 0x18 || context || hash` (FIPS 205 Algorithm 22).
- `opt_rand = PK.seed`, so signing needs no randomness.
- Output: the authorization, `tag || public_key || signature`, 7,889 bytes.

Krusty exposes no way to sign other bytes or another context with these keys.
A signature made here can only ever be a transaction authorization.

Nothing in the signature binds it to one network: the keys are the same on
every network and the context is fixed. Replay across networks is prevented
only by what the transaction hash commits to (Open question 5).

### Address

Under the network's default account definition an address is
`BLAKE2s-256(u32le(15) || "SNPQ/ADDRESS/v0" || tag || public_key)`. This comes
from `ledger_core`, and the account model around it is still moving (see Open
questions). So the address is
**provisional**: unlike the key derivation, it tracks the unreleased network
and changes if the network's does. The changelog and the function's
documentation say so.

### Interface

Rust, in a new `krusty_kms::l1_account` module:

```rust
#[non_exhaustive]
pub enum L1Scheme { SlhDsaSha2_128s, SlhBlake2s128s }
impl L1Scheme {
    pub fn from_tag(tag: u8) -> Result<Self>;
    pub fn tag(self) -> u8;
    pub fn name(self) -> &'static str;
}
pub const L1_PUBLIC_KEY_BYTES: usize = 32;
pub const L1_ADDRESS_BYTES: usize = 32;
pub const L1_TX_HASH_BYTES: usize = 32;
pub const L1_MAX_AUTHORIZATION_BYTES: usize = 7_889;
// and on L1Scheme: signature_bytes(self), authorization_bytes(self)

pub fn l1_public_key(mnemonic, passphrase, scheme, account_index) -> Result<[u8; 32]>;
pub fn l1_public_key_from_seed(seed: &[u8], scheme, account_index) -> Result<[u8; 32]>;
pub fn l1_address(scheme, public_key: &[u8; 32]) -> [u8; 32];
pub fn l1_authorize_tx(mnemonic, passphrase, scheme, account_index, tx_hash: &[u8; 32]) -> Result<Vec<u8>>;
pub fn l1_authorize_tx_from_seed(seed: &[u8], scheme, account_index, tx_hash: &[u8; 32]) -> Result<Vec<u8>>;
pub fn l1_verify_tx(authorization: &[u8], tx_hash: &[u8; 32]) -> Result<bool>;
```

`L1Scheme` is `#[non_exhaustive]`: the set of schemes is an open question, and
a third variant would otherwise be a breaking change. `name` is the display
name and the derivation label at once, so it never changes.

WASM exposes `l1PublicKey`, `l1Address`, `authorizeL1Transaction` and
`verifyL1Authorization`. Byte strings cross the boundary as `0x` and lowercase
hex, the form the node's JSON-RPC API uses. The bindings check the length
of each JavaScript string before copying it into WASM.

Failure modes: an unknown tag, an out-of-range index, a seed that is not 64
bytes, a hash that is not 32 bytes or an invalid mnemonic is an error.

A seed must be the 64 bytes BIP-39 produces. `pq_account` accepts a seed of
any length; this module is stricter, so that a truncated or foreign seed is an
error and not a different wallet. Relaxing it later would be additive.

An unknown tag is reported as `InvalidDerivationPath`, the variant `pq_account`
uses for an unknown scheme id. The name fits a wire tag poorly; `KmsError` has
no better variant, and adding one is outside this note.

`l1_verify_tx` never panics on untrusted bytes and checks the length before
any hashing. It returns `Ok(false)` for an empty input, a wrong length for
the tag or a signature that does not verify, and an error when it cannot
judge: a tag no scheme here has. "Cannot check" must not read as "invalid",
or a wallet would call a valid authorization under a scheme Krusty does not
know forged. Only `Ok(true)` confirms that the embedded key signed the hash.
The caller also checks the key hash against the active keys and threshold
of the account for that role. A rotated owner or a guardian may have a key
hash different from the sender address. The public devnet's
`NetworkRules::verify_transaction` performs these checks with trusted state.

Every authorization is verified before it is returned. The guard wipes the
output buffer on failure or unwind. On success the caller takes ownership
of the verified bytes. The guard cannot wipe compiler copies. See the
[memory design](2026-12-16-starknet-l1-wallets.md#compute-and-memory-decision).

The check does not stop every fault. A fault in computing the FORS signature,
or a tree below the top layer off the signing leaf's own path, gives a
signature that verifies. The FORS public key is recomputed from the FORS
signature, and each lower tree's root from the same nodes its authentication
path is read from, so the layer above signs the faulty value, and that layer's
WOTS+ key has then signed a message other than the one a clean run signs.
Signing twice and comparing would catch a transient fault of either kind, at
twice the signing time. Krusty does not, as fault injection on the host is
outside what a software signer defends against.

### Engine

Before this work, `pq_account/slh.rs` is FIPS 205's algorithms fixed to the
128s parameters and one concrete hash suite, in one 424-line file. Steps 1 to
5 turn it into one internal engine, `crate::slh`, with no change to
`pq_account`'s keys or signatures at any step:

- `slh.rs` holds the parameter set, the hash-suite trait, key generation,
  signing and verifying. `slh/address.rs`, `slh/wots.rs`, `slh/tree.rs` (Merkle
  trees, XMSS and the hypertree) and `slh/fors.rs` hold the structures, and
  `slh/blake2s.rs` what BLAKE2s suites share. The split keeps each file under
  the file-size limit.
- `Params` carries the numbers of a parameter set (d, h', k, a) and derives
  every length from them. 128s is the only set today. Compile-time assertions
  hold every limit the engine's integer arithmetic relies on, so a parameter
  set that breaks one does not build.
- `Address` holds FIPS 205's address as fields and encodes it three ways: the
  32-byte form, the 22-byte compressed form of the SHA-2 instantiation, and
  the network's 20-byte form.
- `HashSuite` is the six functions bound to a `PK.seed`. There are three
  suites: the existing `pq_account` BLAKE2s one, SHA-256, and the network's
  BLAKE2s one.
- A key is `SecretKey<S>`: it carries its suite and its parameter set, and
  signing is its method, so a key cannot sign under another suite or set.

No new dependency: `blake2` 0.11 and `sha2` 0.11 are in the graph with
`zeroize`, and the SHA-2 `PRF_msg` uses Krusty's own `zeroizing_hmac`. Secrets
stay in `Zeroizing` buffers and on hash cores that wipe on drop.

Alternative considered: the RustCrypto `slh-dsa` crate for tag 1, as
`ledger_core` does. It is pinned there at a release candidate (`=0.2.0-rc.5`),
would be a second SLH-DSA implementation in the tree, and does not cover the
BLAKE2s scheme.

## Verification

- Tags 1 and 2 (each lands with its scheme): key, address and authorization
  equal `ledger_core`'s `SigningKey::from_seed` and `authorize_tx` byte for
  byte. The generator, `tools/l1-account-vectors.rs`, arrives with step 6 and
  runs in that repository.
- Tag 1 against two more sources. NIST's ACVP sample vectors for
  SLH-DSA-SHA2-128s: every key generation case, every deterministic signing
  case of the internal interface, and one verification case per outcome (the
  two with a signature one byte short or long are refused on length).
  OpenSSL 4.1.1 reproduces the key, and an authorization from the test
  mnemonic. For current commands see `openssl_authorization` in
  [the generator](../../tools/l1-wallet-vectors.py) and the
  [fixture guide](../../crates/kms/tests/fixtures/README.md#starknet-l1-devnet).
- Derivation: fixed vectors from the BIP-39 test mnemonic, reproduced in full
  outside Krusty: Python for the derivation, then OpenSSL 4.1.1 for the SHA-2 key
  generation and an independent Python implementation for the BLAKE2s
  one.
- The engine, before any L1 code: `pq_account`'s recorded vectors pass byte
  for byte at every step.
- The [installed WASM consumer](../../cross-tests/consumer/verify-l1-wasm.mjs)
  compares keys, addresses, authorizations and transactions with the public
  wallet fixtures across all four schemes.
- The [signing benchmarks](../l1-benchmarks.md) cover native and WASM paths.

## Open questions

1. **Which schemes exist.** `ledger_core` at `3de81e7` has tags 1 and 2, and
   `spq_getNetwork` reports a single `scheme` per network. The set may grow.
2. **Account definitions.** The network's account design has several owner
   keys with a threshold, a guardian and watchtowers. This note derives one
   key per (scheme, index). A role would be a new label in the path, not a
   change to this mapping.
3. **Transaction hash.** Krusty signs a hash it is given. Once the format is
   settled, Krusty should compute the hash from the transaction itself, as
   it does for Starknet transactions.
4. **Address.** `l1_address` ships under the reference's single-key
   definition, marked provisional. Any other account definition waits for
   the network.
5. **Replay across networks.** In `ledger_core` at `3de81e7`, the transaction
   hash the node uses commits to no network identifier; a newer transaction
   form there does. Until the format is settled, whether an authorization
   made for one network is valid on another is unknown. To verify with the
   network's authors before any wallet signs for more than one network.

## Not in this note

The transaction format and its hash, fee and nonce handling, the node's RPC
API, and everything in Bramble: network support, vault storage, discovery and
the signing UI.
