# Starknet L1 signers: the 128f schemes

The two schemes extend the same deterministic signer.

1. The engine's second parameter set, and `l1_account`'s SLH-BLAKE2s-128f
   scheme (tag 3).
2. `l1_account`'s SLH-DSA-SHA2-128f scheme (tag 4), held to NIST's vectors.

It extends [2026-12-09](2026-12-09-starknet-l1-signers.md), which holds the
key derivation, the address, the signed message and the interface. None of
those change.

## Context

The [public devnet](https://github.com/starkware-libs/starknet-l1/tree/669b40a)
supports tags 1–3. Tag 4 follows [Krusty #312](https://github.com/starknet-innovation/krusty-kms/pull/312)
and FIPS 205. Wallets need to check which scheme the target network accepts.

## Schemes

| Tag | Scheme | Hash | Public key | Signature |
|---|---|---|---|---|
| 3 | SLH-BLAKE2s-128f | BLAKE2s-256, the network's own instantiation | 32 B | 17,088 B |
| 4 | SLH-DSA-SHA2-128f | SHA-256 (FIPS 205 §11.2.1) | 32 B | 17,088 B |

Both use the 128f parameters of FIPS 205 Table 2: h = 66, d = 22, h' = 3,
a = 6, k = 33, m = 34. Signing takes about a twentieth of the hash calls it
takes at 128s, and a signature is a little over twice as long. Tag 4 is a FIPS 205 parameter set.
Tag 3 is the network's own, as tag 2 is.

Tag 3 hashes as tag 2 does, with one difference. The 128f parameters read
m = 34 bytes of `H_msg`, and a BLAKE2s digest is 32. So the digest seeds MGF1
(RFC 2437 §10.2.1), in the shape of FIPS 205's SHA-2 `H_msg`, under a
seventh tag:

```text
D     = H("SLH-D/v0", R || PK.seed || PK.root || M)
B(i)  = H("SLH-M/v0", R || PK.seed || D || u32be(i))
H_msg = Trunc_34(B(0) || B(1))
```

where `H(tag, data) = BLAKE2s-256(u32le(8) || tag || data)`. A 128s digest is
still `Trunc_30(D)`: the two are different bytes, not a prefix of one another.

## Design

### Interface

`L1Scheme` gains two variants. It is `#[non_exhaustive]`, so this breaks no
caller that compiles today:

```rust
pub enum L1Scheme { SlhDsaSha2_128s, SlhBlake2s128s, SlhBlake2s128f, SlhDsaSha2_128f }
```

`L1_MAX_AUTHORIZATION_BYTES` grows from 7,889 to 17,121. A caller that sized
a buffer from the constant is right after the change; one that wrote 7,889
is not, and `L1Scheme::authorization_bytes` gives the length per scheme.

`l1_verify_tx` now judges tags 3 and 4, where before it returned an error for
them as tags this build does not know.

### Keys

The scheme's name is its derivation label, so each 128f scheme has keys of its
own: `m/"Starknet L1 account"/"SLH-BLAKE2s-128f"/u32be(i)` and
`.../"SLH-DSA-SHA2-128f"/...`. A 128s key and a 128f key of one hash share no
secret. SLH-DSA's security argument is for one parameter set per key: the two
sets would compute the same WOTS+ and FORS secrets from one `SK.seed` at
every address both reach. No practical attack is known from that, since two
signatures would have to meet at one such address, but separate keys keep the
argument whole at no cost.

An account's address commits to its scheme's tag, so the same mnemonic gives
four unrelated accounts per index, one per scheme.

### Engine

- `Params::F128` is the second set. The compile-time assertions of the first
  note cover it: its tree index takes 63 bits, the most the engine's `u64`
  arithmetic allows.
- `H_msg` yields up to 34 bytes, and `HashSuite::h_msg` takes `m`. A suite
  must fill the first `m` bytes for every `m` up to 34. The two MGF1 suites
  (SHA-256, and `pq_account`'s BLAKE2s) give the same bytes as before for
  m = 30; the network's BLAKE2s suite branches on `m` as above.
- Nothing else in the engine depends on the set. WOTS+ is the same at both
  (n = 16, lg w = 4), and the trees take their heights from `Params`.

`pq_account` is unchanged: it uses 128s alone, and its recorded vectors pass.

## Verification

- Tag 4 against NIST's ACVP sample vectors for SLH-DSA-SHA2-128f, as tag 1 is
  against the 128s ones: every key generation case, every deterministic
  signing case of the internal interface, and one verification case per
  outcome. OpenSSL 4.1.1 reproduces a key and an authorization.
- The public node at `669b40a` generates the first three schemes' keys,
  addresses and authorizations. OpenSSL independently generates both FIPS
  schemes. The generator compares the complete authorization on the overlapping
  scheme before saving its digest. See the [fixture guide](../../crates/kms/tests/fixtures/README.md).
- Derivation: fixed vectors from the BIP-39 test mnemonic for both schemes,
  reproduced outside Krusty as in the first note.
- The engine on its own hash suite signs and verifies at both sets.

For network binding and wallet interfaces see the
[wallet design](2026-12-16-starknet-l1-wallets.md).
