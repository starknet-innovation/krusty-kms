# Starknet L1 transactions: the body, its hash and the signed bytes

Status: draft for discussion. This note describes the design once both steps
below have landed. It arrives with the first, so at that commit step 2 is not
built yet:

1. `l1_transaction`: a transaction's body, its canonical encoding, its
   decoding and its hash.
2. The signed transaction: a body with its authorizations, as the bytes a
   node takes.

It builds on [2026-12-09](2026-12-09-starknet-l1-signers.md) and
[2026-12-14](2026-12-14-starknet-l1-128f-signers.md), which hold the keys,
the address and the authorization. None of those change.

## Context

`l1_account` signs a 32-byte transaction hash. Until now the caller had to
compute that hash, and nothing outside the network's reference implementation
could: there is no library for Starknet L1 as starknet.js is for Starknet.
Each wallet would write its own encoder for a format that is not released
and has no test vectors. Krusty holds one, so the wallets built on it (a
browser extension, mobile apps, a terminal client) share it.

Source: the `ledger_core` crate of the network's reference implementation,
modules `encoding`, `transaction_kinds`, `account_definition`,
`account_delays`, `signer_set` and `metadata`. The node API calls the format
`action_v1`.
It is later than commit `3de81e7` of the public `starkware-libs/starknet-l1`
repository, which the first note reads, and differs from it: the hash tag is
`SNPQ/TX/ACTION/v0`, a body carries no account declaration, the guardian
alone may sign a recovery, and a body ends with optional metadata.

## Format

A transaction is an action an account sends. There are three: transfers, a
change to the account's definition, and an alert. Integers are fixed-width
little-endian, a list is a `u32` count then its items, an optional field is
one byte (0 absent, 1 present) then the value, and nothing is padded.

```text
body    = version (1 byte, 1) || network (u64) || sender (32)
       || nonce (u64) || price (u128) || priority (u128)
       || signer set (1 byte: 0 owner, 1 both, 2 guardian) || action
       || opt(metadata: 32 bytes)
action  = 0 || count (u32) || count * (recipient (32) || amount (u128))
        | 1 || definition change
        | 2 || alert level (1 byte, 0 to 3)
change  = opt(key hashes: count (u32) || count * 32) || opt(threshold: 1 byte)
       || opt(transfer delay: u64) || opt(owner delay: u64)
       || opt(recovery delay: 0 never | 1 || u64)
       || opt(watchtowers: count (u32) || count * 32)
       || guardian (0 kept | 1 cleared | 2 || address (32))

tx_hash     = BLAKE2s-256(u32le(17) || "SNPQ/TX/ACTION/v0" || body)
transaction = kind (1 byte, 0) || body
           || signer set (1 byte, the body's)
           || owner's authorization, when the set has the owner
           || guardian's authorization, when the set has the guardian
```

An authorization is `l1_account`'s: `tag || public key || signature`, its
length fixed by its tag. The hash covers the body and no signature. The
network id is in the body, so a transaction signed for one network is not
valid on another. That closes the replay question the first note left open.

The metadata is 32 bytes the sender chooses. The network gives them no
meaning and no rule reads them. Metadata of zeros is not the same body as no
metadata.

## Design

### Interface

```rust
pub struct L1ActionBody {
    pub network: u64,
    pub sender: [u8; 32],
    pub nonce: u64,
    pub price: u128,
    pub priority: u128,
    pub signer_set: L1SignerSet,   // Owner | Both | Guardian
    pub action: L1Action,          // Transfers | ChangeDefinition | Alert
    pub metadata: Option<[u8; 32]>,
}

impl L1ActionBody {
    pub fn check(&self) -> Result<()>;
    pub fn encode(&self) -> Result<Vec<u8>>;
    pub fn decode(bytes: &[u8]) -> Result<Self>;
    pub fn tx_hash(&self) -> Result<[u8; 32]>;
}

// Step 2.
pub struct L1Transaction {
    pub body: L1ActionBody,
    pub owner: Option<Vec<u8>>,     // an authorization, as l1_authorize_tx gives it
    pub guardian: Option<Vec<u8>>,
}

impl L1Transaction {
    pub fn encode(&self) -> Result<Vec<u8>>;
    pub fn decode(bytes: &[u8]) -> Result<Self>;
}
```

The version is not a field: this module writes version 1 and reads nothing
else.

These are pure functions. Signing stays where it is: the caller takes
`tx_hash()` to `l1_authorize_tx`, as a Starknet wallet takes a transaction
hash to `sign_stark_hash`. Krusty is a library in the wallet's process, not a
trust boundary, so a signer that took a body in place of a hash would not
stop a wallet from signing something other than what it shows. What this
module gives a wallet is one encoder, and a decoder to build its review
screen from the bytes it is about to sign.

### What is checked

Encoding and decoding hold a body to the same rules, so a value that encodes
is one that decodes. They are rules the reference applies to a body on its
own, before it reads any state: `ledger_core`'s `ActionBody::check` and the
caps of its types, and the node's rule that transfers name a recipient:

- at most 16 transfers, 8 key hashes and 8 watchtowers, and an alert level
  of at most 3;
- transfers name at least one recipient, and each moves a positive amount;
- the guardian alone signs only a recovery: a definition change that names
  no field but the key hashes and the threshold;
- an alert is not signed with the guardian.

This is stricter than the reference's decoder, which applies the caps and
the alert level when it decodes and the rest at admission. A wallet has no
use for a body no node takes.

A node refuses two more things without reading state, which need the
network's parameters and are not checked here: a body whose network is not
the node's, and a priority above the network's cap for a definition change
or an alert.

Everything that reads the state is left to the network: the nonce, the
balance, whether the signer set is the one the account's definition asks
for, and whether a change gives a valid definition (key hashes in increasing
order, a threshold they can meet, delays within the network's bounds).

Decoding takes untrusted bytes. Every read is bounds-checked, a count is
held to its cap before anything is allocated, and trailing bytes are an
error. An unknown version, kind, action, signer set, option byte or scheme
tag is refused. Bytes that are refused give `DeserializationError`, whether
they are malformed or encode a body that breaks a rule. A value that is
refused when it is encoded gives `SerializationError`, except an
authorization of a scheme this build does not know, which gives
`l1_verify_tx`'s `InvalidDerivationPath`. An authorization that does not
verify gives `CryptoError` both ways.

A signed transaction (step 2) encodes and decodes only if its authorizations
are those of the body's signer set, each well-formed for its tag, and each
verifies on the body's hash. That does not say whose keys they are: the
account's definition, in the network's state, does.

### Stability

The format is not released, so these types will change with it. The enums
are `#[non_exhaustive]`: a new action, signer set or delay is not a breaking
change. The structs have public fields and are built as literals, so a new
field of a body or of a definition change is one: the metadata was such a
field, added to the format a day after this module was written. That cost is
accepted until the network fixes the format; `l1_transaction` should not be
in a release that promises stability before then.

### Not here

Gas, fees, the node's JSON-RPC API and its error codes are not in Krusty.
The gas constants are provisional and part of the gas depends on state. They
belong with the node client, in the wallet logic built on Krusty.

## Verification

- `tools/l1-transaction-vectors.py` is a second implementation of the body's
  encoding and hash, written from `ledger_core`'s source and not from this
  module. Its output is `tests/fixtures/l1_transaction_vectors.json`:
  fourteen bodies that cover each action, each signer set and every field of
  a definition change, with each list at its cap and each integer field at
  or near its widest value. Five carry metadata, one of them zeros.
- The tests hold encoding, hash and decoding to those vectors, write one
  body's layout out byte by byte, and check that the hash moves with every
  field of the body.
- Each rule is checked both ways: the body does not encode, and its encoding
  as the reference would write it does not decode. The recovery rule is
  checked once per field a recovery may not name.
- Every prefix of every vector is refused. At every position of every
  vector, five byte values are tried (0, 1, 2, 3 and 255): each either is
  refused or decodes to a body that encodes back to the same bytes.
- For the signed transaction, one transaction per signer set is compared
  with its parts laid end to end, and its SHA-256 is pinned. The tests then
  refuse a missing or extra authorization, a corrupted one in each position
  of each signer set, one of another body, an unknown scheme tag and
  trailing bytes.

Not done:

- No comparison against `ledger_core` itself. The reference pins no vector
  for this format, and its own `encoding` module says so. The body vectors
  come from implementations that read the same source.
  starkware-libs/starknet-pq#438 asks the network's team for pinned vectors.
- No second implementation covers the signed transaction's bytes. Its pins
  are this module's own output. The authorizations inside them come from
  `l1_account`, which the earlier notes cover.

## Open questions

1. **The format is not released.** It changed between the public repository
   and the source this note reads, then again while this module was in
   review, and its caps are marked as placeholders there. Krusty follows it;
   a consumer must expect this module to change
   until the network fixes the format.

## Not in this note

- WASM, C ABI and mobile exports of `l1_account` and `l1_transaction`.
- The node client, gas and fees.
