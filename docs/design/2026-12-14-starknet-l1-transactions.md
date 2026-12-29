# Starknet L1 transactions: the body, its hash and the signed bytes

Status: draft for discussion. The reference dropped the body's `priority`
field on 21 December 2026. This note describes the format before that, whose
types were deprecated and have since been removed, and
[2026-12-22](2026-12-22-starknet-l1-price-only-body.md) says what changed. A
policy has also gained a delayed fee cap, and the hash takes the chain's name
in the place of the network's id. A network no longer enables schemes one by
one, but takes all four. A byte of flags follows the version, a transfer names
its token, and the metadata follows its length. For all of these, see
[2026-12-24](2026-12-24-starknet-l1-slip27-and-fee-cap.md). The
work has two steps, and both are built and described here:

1. `L1ActionBody`: a transaction's body, its canonical encoding, its
   decoding and its hash.
2. `L1Transaction`: the signed transaction, a body with its authorizations,
   as the bytes a node takes. Its format changed upstream while step 1 was
   in review, so it was designed against the reference as it stood after
   that change.

It builds on [2026-12-09](2026-12-09-starknet-l1-signers.md) and
[2026-12-14](2026-12-14-starknet-l1-128f-signers.md), which hold the keys,
the address and the authorization. None of those change.

## Context

`l1_account` signs a 32-byte transaction hash. Until now the caller had to
compute that hash, and nothing outside the network's reference implementation
could: there is no library for Starknet L1 as starknet.js is for Starknet.
Each wallet would write its own encoder for a format that is not released
and has no published test vectors. Krusty holds one, so the wallets built on it (a
browser extension, mobile apps, a terminal client) share it.

Source: the `ledger_core` crate of the network's reference implementation,
modules `encoding`, `transaction`, `account_policy`, `logical_key`,
`triplet`, `delay`, `transaction`, `metadata`, `authorization` and
`role_lists`, at commit `00d34a7` (18 December 2026) of
`starknet-innovation/starknet-pq`. Step 1 was first read at `2f9ce4b`,
and the body was next checked at `817082f`.

That is later than the source the first note reads, and the format moved a
long way in between. These upstream changes shaped what is here:

- #461: a list's count is one byte, and each list has a cap.
- #513: an account has a policy of triplets. The signer set left the body,
  and the network id moved from the body to the hash's input.
- #455: a transaction's encoding starts with its body, with no kind byte.
  That matters only to step 2.
- #584: the hash tag is `SNPQ/TX/v0`.
- #549: a transfer may name no recipient.
- #542: a priority above the price is refused.
- #564: a guardian signs with at most six keys.
- #532 (`b740a7d`): no transfer pays the sender, and the recipients of a
  body strictly increase. It came after step 1 and is a new rule of the
  body.

## Format

A transaction is an action an account sends. There are three: transfers, a
new policy for the account, and an alert. Integers are fixed-width
little-endian, a list is a one-byte count then its items, an optional field
is one byte (0 absent, 1 present) then the value, a flag is one byte (0 or
1), and nothing is padded.

```text
body    = version (1 byte, 1) || sender (32) || nonce (u64)
       || price (u128) || priority (u128) || action
       || metadata (0 | 1 || 32 bytes)
action  = 0 || triplet (1 byte) || count || count * (recipient (32) || amount (u128))
        | 1 || triplet (1 byte) || policy
        | 2 || alert level (a delay)
policy  = count || count * key
       || count || count * triplet row      (for transfers)
       || count || count * triplet row      (for policy changes)
       || guardian (0 | 1 || address (32))
       || count || count * watcher address (32)
       || threshold as guardian (0 | 1 || 1 byte)
       || threshold as watcher (0 | 1 || 1 byte)
key     = 1 || public key | 2 || public key || public key
public key  = scheme tag (1 byte, 1 to 4) || 32 bytes
triplet row = guardian required (0 | 1) || owner threshold (1 byte) || delay
delay   = 1 byte, 0 to 11
tx_hash = BLAKE2s-256(u32le(10) || "SNPQ/TX/v0" || network (u64) || body)

transaction   = body || count || count * authorization     (sender)
                     || count || count * authorization     (guardian)
authorization = scheme tag (1 byte, 1 to 4) || public key (32)
             || signature (its length is fixed by the scheme)
```

The network's id is not in the body. It is in the hash's input, so a
signature for one network is not valid on another. That closes the replay
question the first note left open. The body's bytes do not say which network
they are for: the caller gives the id to `tx_hash`. The hash covers the id
and the whole body, and no signature.

A policy's triplets are the ways to authorize an action: whether the
guardian signs, how many of the account's keys sign, and how long the action
then waits. A policy lists up to six for transfers and up to six for policy
changes. A transfer or a policy change names the one its signers meet by its
position, and the position is signed, so the signatures cannot be counted
against another triplet. A policy change carries the whole new policy:
nothing is kept from the one in force.

A key is one public key, or two of schemes that hash with different
functions, in the order the network tries them. The network takes a signature from
the first whose scheme it has enabled and does not flag as unsafe or, if it
flags every enabled one, from the first enabled, and from no other. The two
count once toward a threshold.

The twelve delays are zero, ten and thirty minutes, two and six hours, one,
two and four days, and one, two, four and eight weeks.

The metadata is 32 bytes the sender chooses. The network gives them no
meaning and no rule reads them. Metadata of zeros is not the same body as no
metadata.

A signed transaction is the body, then two lists of authorizations: those
of the sender's keys, then those of its guardian's keys. Each list has a
one-byte count. The sender's list has at most twelve entries and the
guardian's at most six. An authorization is what
`l1_authorize_tx` returns for the body's hash: the scheme tag, the public
key and the signature. The tag fixes its length, so an entry carries no
length of its own. There is no kind byte before the body and no signer-set
byte. An earlier draft of this step had both, and upstream removed them.
The lists are not in the hash.

## Design

### Interface

```rust
pub struct L1ActionBody {
    pub sender: [u8; 32],
    pub nonce: u64,
    pub price: u128,
    pub priority: u128,
    pub action: L1Action,
    pub metadata: Option<[u8; 32]>,
}

pub enum L1Action {
    Transfers { triplet: u8, transfers: Vec<L1Transfer> },
    ChangePolicy { triplet: u8, policy: L1AccountPolicy },
    Alert(L1Delay),
}

pub struct L1AccountPolicy {
    pub keys: Vec<L1LogicalKey>,              // first, and an optional second
    pub transfer_triplets: Vec<L1Triplet>,
    pub change_config_triplets: Vec<L1Triplet>,
    pub guardian: Option<[u8; 32]>,
    pub watchers: Vec<[u8; 32]>,
    pub threshold_as_guardian: Option<u8>,
    pub threshold_as_watcher: Option<u8>,
}

impl L1ActionBody {
    pub fn check(&self) -> Result<()>;
    pub fn encode(&self) -> Result<Vec<u8>>;
    pub fn decode(bytes: &[u8]) -> Result<Self>;
    pub fn tx_hash(&self, network: u64) -> Result<[u8; 32]>;
}

pub struct L1Transaction {
    pub body: L1ActionBody,
    pub sender: Vec<Vec<u8>>,       // authorizations of the sender's keys
    pub guardian: Vec<Vec<u8>>,     // authorizations of its guardian's keys
}

impl L1Transaction {
    pub fn encode(&self, network: u64) -> Result<Vec<u8>>;
    pub fn decode(bytes: &[u8], network: u64) -> Result<Self>;
}
```

With them come `L1Transfer`, `L1LogicalKey`, `L1PublicKey` (a scheme and 32
bytes), `L1Triplet`, `L1Delay`, `L1AccountPolicy::single_key` (the policy of
an account that has set none) and the caps `L1_MAX_TRANSFERS` (16),
`L1_MAX_LOGICAL_KEYS` (12), `L1_MAX_GUARDIAN_SIGNATURES` (6),
`L1_MAX_TRIPLETS` (6) and `L1_MAX_WATCHERS` (6).

The version is not a field: this module writes version 1 and reads nothing
else. The network is not a field either, because it is not in the bytes: a
wallet passes the id of the network it sends to.

These are pure functions. Signing stays where it is: the caller takes
`tx_hash(network)` to `l1_authorize_tx`, as a Starknet wallet takes a
transaction hash to `sign_stark_hash`. Krusty is a library in the wallet's
process, not a trust boundary, so a signer that took a body in place of a
hash would not stop a wallet from signing something other than what it
shows. What this module gives a wallet is one encoder, and a decoder to
build its review screen from the bytes it is about to sign.

`L1Transaction` does not sign either. The caller puts the authorizations
`l1_authorize_tx` returned into the two lists, by increasing public key,
and `encode` gives the bytes to send. Its `encode` and `decode` take the
network's id, which the body's do not, because they verify the
authorizations on the body's hash and the id is in that hash's input. An
authorization stays the `Vec<u8>` that `l1_account` makes and reads.

### What is checked

`encode`, `decode` and `tx_hash` hold a body to the same rules, so a body
that encodes is one that decodes, and the reverse. They are the rules the
reference applies to a body on its own, with no state and no parameter of
the network: its decoder's, and those of `TxBody::check`.

- A priority above the price is refused before any other rule.
- A transfer or a policy change names a triplet by a position below 6.
- Transfers name at most 16 recipients, and may name none. Each moves a
  positive amount.
- No transfer pays the sender. The recipients strictly increase, compared
  as 32-byte strings, so none is in a body twice.
- An alert's level is zero, which clears it, or from two hours to two weeks.
- A policy has 1 to 12 keys, in increasing order of their first public key
  (scheme tag, then bytes). No public key is in it twice, and the two public
  keys of one key hash with different functions.
- Each list of triplets has 1 to 6, none twice. Each triplet has someone
  sign, asks for no more owners than the policy has keys, and asks for a
  guardian only if the policy names one. A transfer triplet waits a week at
  most.
- The guardian is not the account itself. There are at most 6 watchers, in
  increasing order.
- A role threshold, where present, is from 1 to the number of keys. A
  guardian threshold is also at most 6.

A node refuses two more things without reading state. They need the
network's parameters, which this module does not have, so they are not
checked here: a policy with a key none of whose schemes the network has
enabled, and, for a policy change or an alert, a priority above the
network's cap.

Everything that reads the state is the network's to judge: the nonce, the
balance, whether the policy in force has a triplet at the position named,
and whether the signatures meet it.

Decoding takes untrusted bytes. Every read is bounds-checked, a count is
held to its cap before anything is allocated, and trailing bytes are an
error. An unknown version, action, scheme tag, delay, flag or option byte is
refused. Bytes that are refused give `DeserializationError`, whether they
are malformed or encode a body that breaks a rule. A body that is refused
when it is encoded or hashed gives `SerializationError`, naming the first
rule it breaks.

### What is checked of a signed transaction

`L1Transaction::encode` and `decode` hold a transaction to the same rules,
those the reference applies with no state: its decoder's, and the
signature checks of `RoleLists::verify_signatures`.

- The body keeps the rules above.
- The sender's list has at most 12 authorizations and the guardian's at
  most 6. Each is a known scheme's tag, a public key and a signature of
  that scheme's length.
- In each list the public keys strictly increase, compared as the tag then
  the key, so no key signs twice in a role. A key may be in both lists
  once.
- Each authorization verifies on the body's hash for the network given.

That says the keys in the authorizations signed this body for this network.
Three things are not checked, because they need the network's state or its
parameters:

- whether the keys are the sender's or its guardian's;
- whether there are as many as the triplet asks for. A transaction with two
  empty lists encodes, and no policy accepts it;
- whether the network has enabled an authorization's scheme.

A transaction that decodes is therefore not one a node accepts. A wallet
must not show it as authorized on that ground.

`decode` takes untrusted bytes, with the same care as the body's. It
verifies every signature, up to eighteen of them, each a few thousand
hash calls. It does so only after the bytes are found well-formed, so
malformed bytes cost no verification, but well-formed bytes with full lists
cost all of it. A caller that decodes bytes from others should bound how
many it takes.

On `encode`, a body or a list that breaks a rule gives `SerializationError`.
On `decode`, bytes that are malformed or break a rule give
`DeserializationError`. On both, an authorization that does not verify
gives `CryptoError`.

### Stability

The format is not released, so these types will change with it. The body changed
several times in a week upstream with no change to its version byte or its
hash tag, so the bytes of an earlier format cannot be told from the current
one by inspection. A consumer must not keep encoded bodies across an upgrade
of this module and expect them to mean the same.

`L1Action` and `L1Delay` are `#[non_exhaustive]`: a new action or delay is
not a breaking change. `L1Delay` has no public list of its values, because the
length of such a list would change with them. The structs have public fields and are built as
literals, so a new field of a body, a policy, a triplet or a signed
transaction is one. That cost
is accepted until the network fixes the format; `l1_transaction` should not
be in a release that promises stability before then.

### Not here

Gas, fees, the node's JSON-RPC API and its error codes are not in Krusty.
The gas constants are provisional and part of the gas depends on state. They
belong with the node client, in the wallet logic built on Krusty.

## Verification

- `tools/l1-transaction-vectors.py` is a second implementation of the body's
  encoding and hash, written from `ledger_core`'s source and not from this
  module. Its output is `tests/fixtures/l1_transaction_vectors.json`,
  thirteen bodies: transfers (one, and sixteen with every integer at its
  widest), four policies (a single key; every list at its cap with every
  option present; keys of one and of two public keys, in both orders of hash
  function, with the sender as its own watcher; a guardian-only policy),
  three alerts, and four with metadata, one of them zeros. Between them the
  policies use all four scheme tags.
- The fixture was run through `ledger_core` itself at `817082f`, in a
  throwaway program that links both crates and is not part of the
  repository. The reference decoded each of the thirteen encodings, encoded
  it back to the same bytes and gave the same hash. That program has not
  been run again since the hash tag became `SNPQ/TX/v0` and the full
  policy's guardian threshold became 6. The one body the reference pins in
  `transaction_test.rs` at `00d34a7` is checked in this repository, bytes
  and both hashes.
- At that same `817082f` commit the program compared the two on about 5.4
  million mutated encodings of bodies. They accepted and refused the same
  inputs. It has not been run again since the hash tag changed.
- The tests hold encoding, hash and decoding to the vectors, and write out a
  transfer's layout, a policy's layout and the hash's input byte by byte.
- One test holds the module to the one body `ledger_core` pins in
  `transaction_test.rs` at `00d34a7`: its bytes, and its hash on network 42
  at two triplet positions.
- Each rule is checked both ways: the body does not encode, and its encoding
  as the reference would write it does not decode.
- The hash is checked to move with the network id and with every field.
- Every prefix of every vector is refused. At every position of every
  vector, all 256 byte values are tried: each either is refused or decodes
  to a body that encodes back to the same bytes.

For the signed transaction:

- The tests sign one body with two keys of the sender and two of its
  guardian, at the two 128f schemes. They hold the encoding to the body's
  bytes followed by the two lists, decode it back, and pin the SHA-256 of
  three encodings: both lists, the sender's alone, the guardian's alone.
  The pins are of Krusty's own encodings under `SNPQ/TX/v0`. An earlier
  comparison, on the reference at `ca09052`, showed the same four keys and
  the same authorizations for the previous hash tag. It was not repeated
  after the tag changed, so these pins are not claimed to be the
  reference's.
- Outside the repository: the reference, in the same throwaway program at
  `817082f`, decoded the encodings of that earlier hash tag, and one with
  two empty lists, and accepted each in `verify_stateless`. That check was
  not run again after the hash tag or the one-label keys changed.
- Outside the repository, in the other direction, and only at `817082f`:
  Krusty decoded and verified a transaction the reference built and signed,
  with four owner authorizations of two schemes and one guardian
  authorization at 128s. That was not repeated after the hash tag changed.
- Outside the repository, at that same commit: the program compared the two
  on about 84,000 mutated or malformed signed encodings. They agreed on
  each: accepted, bad signature, or refused. That was not repeated either.
- Twelve sender entries, six guardian entries, and made-up entries of the
  two 128s schemes are read at their length and refused only when verified.
- Each rule on the lists is checked both ways: the transaction does not
  encode, and its bytes as a node would read them do not decode.
- An authorization that does not verify is refused on encoding and on
  decoding: one with a changed signature byte, at each position of each
  list; all four under another body; one whose tag is changed to the other
  scheme of the same length; and all four on another network.
- Malformed bytes are refused: cut short, with trailing bytes, with a count
  above the cap or apart from what follows, or with an unknown scheme tag.

Not done:

- The reference pins one transfer body in its own tests and no policy or
  alert. The wider comparison above is against its code at `817082f`, in a
  program that is not in the repository, so nothing in CI repeats it, and
  it has not been repeated for `SNPQ/TX/v0`. Pinned vectors have been asked
  of the network's team.
- The same holds for the signed transaction. No fixture of it comes from a
  second implementation. The three pins are of Krusty's own encodings under
  the new hash tag. The reference was compared once, outside CI, to the
  encodings of the previous tag.

## Open questions

1. **The format is not released.** It changed between the public repository
   and the source the first draft of this note read, then again while this
   module was in review. Krusty follows it; a consumer must expect this
   module to change until the network fixes the format.
2. **The signed transaction.** Upstream it is no longer a kind byte, a body
   and one authorization per signer: #455 removed the kind byte, and the
   authorizations are now lists by role. The hash tag is `SNPQ/TX/v0`, a
   transfer may name no recipient, a priority above the price is refused,
   and a guardian signs with at most six keys. This follows the reference
   at `00d34a7`. It may move again before the network is released.
3. **The cost of decoding.** `L1Transaction::decode` verifies up to
   eighteen signatures for one call. Whether a decode that checks the
   shape only, and leaves verification to the caller, is also wanted is
   open.

## Not in this note

- WASM, C ABI and mobile exports of `l1_account` and `l1_transaction`.
- The node client, gas and fees.
