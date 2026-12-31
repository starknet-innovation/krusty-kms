# Starknet L1: SLIP-0027 key derivation and the format of December 2026

Status: built, waiting for the reference. The network's reference
implementation, `starknet-innovation/starknet-pq`, is read at two commits:

- `ddcd499`, its `main` on 28 December 2026, for the transaction format and the
  signature schemes a network takes;
- `c536b37`, the head of its pull request 2, for the key derivation. It was
  open when this note was written. This change must not be released before
  that pull request is merged.

It replaces the key derivation of
[2026-12-09](2026-12-09-starknet-l1-signers.md), adds a field to the policy of
[2026-12-14](2026-12-14-starknet-l1-transactions.md) and changes the
transaction hash of [2026-12-22](2026-12-22-starknet-l1-price-only-body.md).

## Key derivation

```text
S       = BIP-39 seed of (mnemonic, passphrase)
base    = SLIP-0021 path m / "Starknet L1 account" / decimal(i) / <scheme label>
SK.seed = Key(base / "SK.seed")[0..16]
SK.prf  = Key(base / "SK.prf")[0..16]
PK.seed = Key(base / "PK.seed")[0..16]
seed    = SK.seed || SK.prf || PK.seed
```

`Key` is the last 32 bytes of a SLIP-0021 node. Each of the four labels of a
path is a level of its own. The index is decimal ASCII with no leading zero,
from 0 to 2^31 - 1. The scheme label is not always the scheme's name:

| Tag | Scheme name | Scheme label |
|---|---|---|
| 1 | `SLH-DSA-SHA2-128s` | the same |
| 2 | `SLH-BLAKE2s-128s` | `Starknet-SLH-BLAKE2s-128s` |
| 3 | `SLH-BLAKE2s-128f` | `Starknet-SLH-BLAKE2s-128f` |
| 4 | `SLH-DSA-SHA2-128f` | the same |

`L1Scheme::name` keeps the name, which is public and which the network uses.
The label is private to the derivation.

Before, an account had one label, `"Starknet L1 account:<scheme>:<index>"`,
and one HMAC-SHA512 expanded its key into the three inputs. The network's
convention moved to the structure of draft
[SLIP-0027](https://github.com/satoshilabs/slips/blob/465d3434a87d73988bd033e0a184639956c7020d/slip-0027.md)
at revision `465d3434a87d73988bd033e0a184639956c7020d`, which gives SLH-DSA
keys a derivation other wallets can share.

- **The draft can move.** The convention pins the revision, and a later one
  needs a review there first. Krusty follows the convention, not the draft.
- **BLAKE2s is an extension.** SLIP-0027 registers neither
  `Starknet-SLH-BLAKE2s-128s` nor `Starknet-SLH-BLAKE2s-128f`. The prefix says
  that these are the network's variants. An earlier revision of the convention
  used the bare names, which give other keys. No released version of Krusty
  used either label in these paths.
- **A signer needs four levels.** A device that gives an application only the
  key of a child of the master node cannot follow this path, which was why
  4.3.0 used one label. The convention leaves device support to be checked on
  each device.
- **No old mode.** The convention replaces the derivation in place and keeps
  no version. Krusty does the same: two derivations behind one set of names
  would give a mnemonic two accounts per index, and the network is not
  released. `docs/migration-5.0.md` gives the way back to an account of 4.3.0.

The scheme tags, the key generation, the address and the signed message do not
change.

## Delayed fee cap

A transfer that waits pays its fee when it is included, so a stolen key that
can only send transfers that wait could still burn the balance in fees. In its
#806 the reference gave each policy a cap on what the waiting transfers may
have paid together:

```text
policy = … || threshold as watcher (0 | 1 || 1 byte) || delayed fee cap (u128)
```

`L1AccountPolicy::delayed_fee_cap` is that field. The rule on it needs no
state, so `check`, `encode` and `decode` apply it: it is above zero if a
transfer triplet has a delay or the policy names a watcher. The largest body
grows from 1,165 bytes to 1,181.

The field is required in Rust and in WASM. A default filled in for a caller
that left it out would be a signed value nobody chose or saw.
`L1_DEFAULT_DELAYED_FEE_CAP`, 10,000 STRK, is the reference's default for a
caller that wants one.

The body's version byte and hash tag did not change. A policy change encoded
without the cap ends 16 bytes early, so neither side reads it.

## Chain IDs

In its #816 the reference replaced the network number with a name:

```text
tx_hash  = BLAKE2s-256(u32le(10) || "SNPQ/TX/v0" || chain ID || body)
chain ID = the name, 1 to 32 characters of A-Z, 0-9 and _, padded on the right
           with zeros to 32 bytes
```

It was `network (u64)`. The reference reserves `SNL1_MAINNET` and
`SNL1_TESTNET`. `SNL1_DEVNET` is the default name of a development network:
two that keep it share signatures, as any two chains of one name do. The body's
bytes, the tag and the signed transaction's layout did not change.

`L1ChainId` holds a name that has been checked, so no function that hashes
takes a number or an unchecked string. It parses any name of that form, as the
reference does: a development network can have a name of its own. That a name is
the one of the chain a user means is for the wallet to check, and in WASM a
misspelt name gives a hash that no chain accepts.

The number is not kept beside the name. No released version takes one for the
current body, and no node verifies it.

## Flags, token and metadata length

On 27 December 2026 the reference changed the body three times, in its #889 and
#895:

```text
before  body     = version (1) || sender (32) || nonce (u64) || price (u128)
                || action || (0 | 1 || metadata (32))
        transfer = 0 || triplet (1) || count || payments
after   body     = version (1) || flags (1) || sender (32) || nonce (u64) || price (u128)
                || action || metadata length (u16) || metadata
        transfer = 0 || triplet (1) || token ID (u16) || count || payments
```

- **Flags.** Every bit is reserved, and a body with one set is refused. Krusty
  writes zero and has no field for it: there is nothing to choose.
- **Token.** One token for all of a transfer's recipients, present even if it
  has none. The one ID is 0, STRK. `L1Action::Transfers::token_id` is an
  `L1TokenId`, required in Rust and in WASM for the reason the fee cap is: it is
  signed, so the caller names it. The enum is non-exhaustive, so another token
  will not break callers.
- **Metadata length.** 0 or 32, and any other is refused. 32 zero bytes are
  still metadata, and hash differently from none.

The largest body grows from 1,181 bytes to 1,183. The version byte and the hash
tag did not change, so the network cannot tell the hash of an earlier body from
that of a new one. Hashes and signatures of the earlier format are to be
discarded. No released version of Krusty made any.

## Signature schemes

In its #867, on 25 December 2026, the reference dropped the set of schemes a
network enables: every network takes all four. No byte that Krusty writes or
reads changed, and no rule it checks. What
[2026-12-14](2026-12-14-starknet-l1-transactions.md) says of enabled schemes no
longer holds. Of a logical key with two public keys, the one to sign is the
first whose scheme the network does not flag as unsafe, or the first if it
flags both. A node lists the flagged schemes for its next block as
`unsafe_schemes` in `spq_getNetwork`, which no longer has a `schemes` field.
Krusty signs with the key it is given: the choice is the wallet's.

## Compatibility

The changes of keys, policy, transfer and hash are breaking and need a major
version:

- A changed key for a valid input is breaking by the release rules, although
  no signature changes and `cargo-semver-checks` does not see it.
- `L1AccountPolicy` and `L1Action::Transfers` are built as literals, so a new
  public field in each breaks their callers. `cargo-semver-checks` fails on
  them until the version is a major one.
- The hash of 4.3.0 takes a number. Those functions are of the types removed
  below, and nothing gives their hash any more.

The types deprecated since
[2026-12-22](2026-12-22-starknet-l1-price-only-body.md) are removed here. They
share the policy's encoder, which no longer writes what 4.3.0 wrote, and they
were to go in the next major version.

## Verification

- The reference's three vector files are copied unchanged, and the native
  tests hold Krusty to every entry: sixteen accounts from the mnemonic to the
  address through each leaf key; twelve bodies and their hashes; four signed
  transactions, signed again by Krusty and equal byte for byte; and 61
  encodings that must not decode.
- `tools/l1-transaction-vectors.py` writes the same format, and the
  WASM tests replay its output and the account vectors.
- Outside the repository, a throwaway program linked Krusty and the reference,
  at `c536b37`, which has `ddcd499` merged in:
  - 96 random BIP-39 seeds and indices, 24 under each scheme, gave the same
    keys and addresses, and sixteen authorizations were the same bytes;
  - on about four and a half million mutated bodies the two accepted the same
    ones, with the same encoding and the same hash on five chains, and refused
    the same ones;
  - on two million generated names the two took the same ones as chain IDs, and
    gave the same hash on each;
  - on a local one-node devnet built from that merge, under each of the four
    schemes: the node included a transfer and two policy changes signed by an
    account of the new derivation, gave back the caps they set, refused a
    waiting transfer whose fee passed a cap of 1, and queued it under the
    default cap;
  - on the same devnet, the steps of `docs/migration-5.0.md` moved the balance
    of an account of the published 4.3.0 to one of the new derivation.

## To do when the reference merges

1. Compare its `docs/wallet_key_derivation_vectors.json`,
   `docs/transaction_vectors.json` and `docs/signed_transaction_vectors.json`
   with the copies in `crates/kms/tests/fixtures/`. If all three are the same,
   nothing else is needed but the commits named in that directory's README and
   in this note.
2. If one differs, copy it and run `cargo test -p krusty-kms --lib l1_`. The
   failures say what moved.
3. Land this in the 5.0.0 release pull request, or fold it into that one. Under
   the release rules a breaking change is not merged before, and the semver
   check of this change alone is red until the version is 5.0.0.
