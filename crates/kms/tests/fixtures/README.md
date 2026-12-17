# Test fixtures

> **Do not fund, reuse, or import anything in this directory.**
>
> These JSON vectors contain **publicly known test mnemonics and private
> keys**. They exist only so the derivation, hashing, and signing tests are
> deterministic and comparable across the Rust, Swift, JVM, Dart, and WASM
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

`l1_transaction_vectors.json` holds bodies of Starknet L1 transactions with
their canonical encoding and hash. It is the output of
`tools/l1-transaction-vectors.py`, an implementation written from the source
of the network's reference implementation and apart from Krusty's. The
reference, the `ledger_core` crate of `starknet-innovation/starknet-pq` at
commit `2f9ce4b`, reproduced it: it decodes each encoding, encodes it back
to the same bytes and gives the same hash. Regenerate the file with that
tool, not by hand.

## Starknet L1 devnet

`l1_account_vectors.json` covers two raw key-generation seeds per scheme.
`l1_wallet_vectors.json` exercises BIP-39, SLIP-0021, the scheme label, the
account index and the transaction authorization. The last case includes a
non-ASCII passphrase and the largest valid index.
`l1_derivation_vectors.json` contains the public inputs and outputs of all
16 [upstream wallet cases](https://github.com/starkware-libs/starknet-l1/blob/394f72fa921314a16971de754ad4e30bd4e31fa2/docs/wallet_key_derivation_vectors.json).
The generator checks the derived key-generation seed and omits intermediate
material from this file.

`l1_definition_vectors.json` pairs the smallest and largest configurations
with their canonical encodings. `l1_devnet_vectors.json` pins actions, IDs
and digests of complete signed transactions. The owner uses tag 3 and index
zero. The guardian uses index one and `guardian_tag` (4 in the mixed pair,
3 otherwise). `l1_request_vectors.json` supplies the matching wallet inputs.
These inputs are public. Never fund the test accounts.

For regeneration use a clean checkout of
[starknet-l1](https://github.com/starkware-libs/starknet-l1/tree/394f72fa921314a16971de754ad4e30bd4e31fa2)
at that exact revision as `$NODE`, Python 3.11+ and OpenSSL with SLH-DSA
(tested with 3.6.5). The node supplies all four tags. OpenSSL must independently
reproduce the full authorization for tags 1 and 4.

```sh
mkdir -p "$NODE/crates/ledger_core/examples"
cp tools/l1-account-vectors.rs "$NODE/crates/ledger_core/examples/l1_vectors.rs"
cp tools/l1-devnet-vectors.rs "$NODE/crates/ledger_core/examples/l1_transactions.rs"
(cd "$NODE" && cargo build --locked --release -p ledger_core --example l1_vectors --example l1_transactions)
python3 tools/l1-wallet-vectors.py "$NODE/target/release/examples/l1_vectors" \
    "$NODE/target/release/examples/l1_transactions" "$NODE/docs/wallet_key_derivation_vectors.json"
```

Pass `--check-node` to the Python command for a read-only comparison of
all six files with the public node. This is the CI path and needs no OpenSSL.
