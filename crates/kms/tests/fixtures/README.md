# Test fixtures

> **Do not fund, reuse, or import anything in this directory.**
>
> These JSON vectors contain **publicly known test mnemonics and private
> keys**. They exist only so the derivation, hashing, and signing tests are
> deterministic and comparable across the Rust, Swift, JVM, and WASM
> ports. Anyone can read them, so any account they control is already
> compromised: never send funds to an address derived from them and never load
> them into a wallet.

The derivation, address, and signing files are byte-identical copies of the
shared vectors in `fixtures/vectors/` at the repository root; that directory's
README lists what each covers. The account-class, Bitcoin, hashing, selector,
SNIP-12, and transaction-hash parity vectors are consumed only by the `krusty-kms` tests.
`selector_vectors.json` holds selectors produced by starknet.js
`hash.getSelectorFromName` (version in its `source`); regenerate it with
starknet.js, and `cross-tests/src/verify-selector-vectors.ts` re-verifies it.
Keep the shared copies in sync when regenerating vectors, and edit the JSON
only through the test tooling that consumes it.

`bitcoin_vectors.json` copies the BIP-84, BIP-322 and BIP-174 vectors from
`bitcoin/bips` (commit in its `_source`). From BIP-174's Test Vectors section
it holds every PSBT: the 20 invalid ones, the 10 valid ones, the 4 that only
fail signer checks, and the 11 distinct PSBTs of the creator, updater,
signer, combiner and finalizer examples (those printed only in hex are stored
as base64). It leaves out the examples' non-PSBT data: the master and WIF
keys, which spend P2SH and P2WSH multisig inputs that this native-P2WPKH
signer refuses, and the extracted network transaction. PSBT version 2
vectors are in BIP-370, not BIP-174, and this signer refuses version 2. `bitcoin_low_r_vectors.json` was
generated outside this repository with `@noble/curves` 1.9.7, an independent
RFC 6979 implementation, by repeating Bitcoin Core's low-R grinding loop around
its `extraEntropy` option; its `_source` records the package integrity hash
and the inputs.

`qsb_hors_v1_vectors.json` is a byte-identical copy of `vectors.json` from the
draft BIP "QSB Wallet Secret Management" (commit `7def99c`); regenerate it
with that BIP's `reference.py`, not by hand.

`slh_dsa_sha2_128s_acvp_vectors.json` and `slh_dsa_sha2_128f_acvp_vectors.json`
hold the SLH-DSA-SHA2-128s and SLH-DSA-SHA2-128f cases of NIST's ACVP sample
vectors for FIPS 205 (`usnistgov/ACVP-Server`, commit in each `_source`):
every key generation case, every deterministic signing case of the internal
interface with the signature stored as its SHA-256, and one verification case
per outcome. NIST is the source of these vectors; each file is a subset of
them with fields renamed. Regenerate them with `tools/l1-acvp-vectors.py`,
not by hand.

`l1_account_mnemonic_vectors.json` holds, under each of the four Starknet L1
schemes, two accounts of the BIP-39 test mnemonic (account 1, and account 0
under the passphrase `TREZOR`) with their public key, address and the SHA-256
of the authorization of one hash. Krusty's native build recorded it. The keys
and addresses are among those of `l1_wallet_key_derivation_vectors.json`; the
authorizations are held only to Krusty, whose signing
`l1_account_vectors.json` holds to the reference from a seed. A
native test and the WASM build replay it, so that the two derive and sign
alike. Regenerate it with
`cargo test -p krusty-kms --release --lib print_the_test_mnemonic_vectors -- --ignored --nocapture`,
not by hand.

`l1_transaction_vectors.json` holds bodies of Starknet L1 transactions with
their canonical encoding and hash. It is the output of
`tools/l1-transaction-vectors.py`, an implementation written from the source of
the network's reference implementation and apart from Krusty's. The reference
is the `starknet-pq-ledger-core` crate (`ledger_core` until it was renamed) of
`starknet-innovation/starknet-pq`. The body has a price and no priority, the
hash covers the tag `SNPQ/TX/v0`, the chain's name and the body, a guardian
threshold is at most 6 and a policy ends with a delayed fee cap. A byte of
reserved flags follows the version, a transfer names its token and the
metadata's length precedes it, as in that crate at `ddcd499`. A throwaway
program decoded every encoding back through the reference at that commit.
Regenerate the file with the tool, not by hand.

Three files are byte-identical copies of the reference's own vectors, from
`docs/` of `starknet-innovation/starknet-pq`. Copy them again when the
reference changes them; never edit them. `l1_account` and `l1_transaction`
are held to every entry.

| File here | File there | Commit |
|---|---|---|
| `l1_wallet_key_derivation_vectors.json` | `wallet_key_derivation_vectors.json` | `c536b37`, the head of its pull request 2, not merged when this was written |
| `l1_reference_transaction_vectors.json` | `transaction_vectors.json` | `ddcd499` |
| `l1_reference_signed_transaction_vectors.json` | `signed_transaction_vectors.json` | `ddcd499` |

The first has sixteen accounts of the BIP-39 test mnemonic, four under each
scheme, with every step of their derivation. The second has bodies with their
encodings and hashes, and encodings that must not decode. The third has signed
transactions with the key generation seeds of their signers, under the two
SHA-2 schemes, and encodings that must not decode.
