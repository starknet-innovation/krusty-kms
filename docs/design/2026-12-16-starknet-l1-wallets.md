# Starknet L1 wallet support

## Decision and scope

Issues #319–327 need a wallet path that a live node can exercise. Keep the
[transaction API](2026-12-14-starknet-l1-transactions.md) from #316 intact.
It uses policy changes and optional metadata and takes the network as an
argument to hashing. The public node puts the network in the body and accepts
partial definition changes. Both formats use version 1 and the same framed
`SNPQ/TX/ACTION/v0` tag. After the tag, the policy format hashes the network
ID followed by the version byte. The public devnet hashes the version byte
followed by the network ID. The remaining fields also differ.
Give the public devnet its own `l1_devnet` module and dedicated binding names.
Share the key derivation, address, authorization and transfer types.
Choose the codec using trusted deployment information before reading bytes.

Target the [public devnet at
394f72f](https://github.com/starkware-libs/starknet-l1/tree/394f72fa921314a16971de754ad4e30bd4e31fa2).
The upstream protocol is experimental. Its first byte alone cannot distinguish
all development formats. Pin the revision in CI, reject unknown fields and
trailing bytes, and review the wire contract before changing the pin. No
fallback decoder or alternate digest is tried on failure.

The KMS crate owns keys, domain separation, configuration rules, byte layout
and signature checks. WASM and the native ABI own representation, lengths,
memory and error translation. Wallets supply the network parameters, current
state and signer identity. Only the devnet test performs network I/O.

## Invariants and failure modes

- Keep the BIP-39 and SLIP-0021 derivation and single-key addresses unchanged.
  Each account starts with its address as its only key hash. Rotation changes
  the active key and preserves the address. Check derivation against all 16
  published wallet vectors. Reject requests containing a declaration.
- Validate ordered, distinct keys and watchtowers, threshold, delays and
  recovery together. Applying a partial change constructs a new definition.
  A failure leaves the old one untouched. Distinguish structural checks from
  checks against supplied network limits and account state.
- The body contains the network and signer set. Hash only the body under
  `SNPQ/TX/ACTION/v0`. Exclude the transaction kind and signatures. Check
  both lengths and role presence before verifying either signature. Enforce
  network scheme membership and each role's active keys independently with
  `NetworkRules`. Without trusted state, even two swapped signatures can
  both verify on the same digest.
- Limit lists before traversal or allocation. At most eight keys, eight
  watchtowers, sixteen transfers, two authorizations and 17,121 bytes per
  authorization. Bound definitions at 579 bytes, bodies at 855 bytes,
  transactions at 35,099 bytes and JSON input at 8,192 bytes. Reject unknown
  schemes separately from invalid signatures. Use no signing retries, cached
  keys, ambient network or mutable global wallet state.
- Use the same four primitives across browser and mobile. Check lengths and
  numeric ranges before conversion. Never include secrets in errors. A
  signing failure returns no signature. Document copies the runtime retains.
- Keep hashing work bounded by the two FIPS parameter sets. Measure complete
  signing calls including derivation and self-verification. Remove allocation
  from repeated hashing without changing hash inputs or wiping guarantees.

## Acceptance and rollout

Compare byte strings with independent public reference fixtures. Exercise
invalid lengths, list counts, tags, network changes, wrong roles, malformed
configurations and corrupted signatures. Require native and WASM approval
of the same test vectors and a real node's acceptance of a signed transfer.
Run the wrapper consumers against the actual shared library. Test optimized
builds as well as debug builds. Time phone hardware separately.

Keep this feature change additive. A focused release after merge owns the
workspace version, dated release entry and protected publication (#325).
Before publication, rollback is a revert of the feature. After publication,
preserve deterministic derivations and distinguish any incompatible network
revision explicitly. A changed address for valid inputs needs a major version
and a recovery plan. No production funds should depend on a devnet format.

## Compute and memory decision

Use the workspace's existing optional Rayon dependency under `parallel`.
The L1 suites distribute independent FORS trees and XMSS layers to native
workers. A layer of 512 leaves can also split into at most 32 groups.
Workers borrow one seed and write disjoint slots. Their stacks, like the
caller's, can retain compiler copies. The caller controls the Rayon pool.
WASM and the existing `pq_account` path stay serial.

The digest selects the entire hypertree position before any FORS work. Run
FORS and its first WOTS+ signature alongside the XMSS layers. Each layer
writes its path and uses the root immediately for the next WOTS+ signature.
Those outputs are adjacent in the standard encoding. The final chunk has
only a path. This removes a serial pass and the array of intermediate roots.
A join completes all writes before the caller verifies or drops the buffer.

FORS opens the chosen leaf in each of at most 33 trees. Its sibling
subtrees cover every other leaf exactly once. During a left-to-right scan
the trailing one bits of the local index count completed pairs. Each pair
consumes the corresponding saved left child. Heights and global indices for
hash inputs follow FIPS 205 Algorithm 15. The scan uses at most 12 nodes
(192 bytes) per active subtree. Compare with a materialized tree in tests.

For XMSS save a sibling before reducing each level into its own first half.
Every parent overwrites only consumed children. Scratch is at most 8 KiB per
active tree, with at most 7 layers for 128s or 22 for 128f. WOTS digits,
chain ends and FORS roots use fixed arrays. SHA-256 absorbs the public key
seed block once per suite. BLAKE2s frames the public prefix on the stack.
Both use RustCrypto for buffering, compression and finalization. The shared
finalizer requires `ZeroizeOnDrop` for the core and buffer and writes each
digest directly into a wiping array.

Allocate one guarded authorization at its final size. Sign into disjoint
16-byte chunks after the tag and key. Verify the exact encoded bytes against
a freshly framed message before transferring ownership to the caller. On
error or unwind, the guard wipes the full allocation. Existing
`pq_account` vectors guard the shared implementation. The
[benchmarks](../l1-benchmarks.md) measure the public wallet path.
Hosts can turn off parallelism without changing outputs.

## Wallet construction boundary

Expose four signing primitives and four devnet functions to encode a full
definition, encode a body, hash it and assemble a signed transaction.
The portable bindings use `ActionBody::hash_encoded` and
`Transaction::encode_parts` to check canonical bytes and hash them directly.
Assembly borrows both authorizations until verification succeeds. A bounded JSON
object is a construction input only. Wide integers use decimal strings so
a JS number cannot round the amount. Exact object fields and separate
present, absent and null cases protect partial changes. One schema in the
KMS crate feeds the typed API and never interprets secrets. The
[wallet guide](../l1-wallets.md) describes the schema and checks that still
need trusted chain state. The codec adds no new dependencies.

## Browser inputs

Use JS string handles to check type and UTF-16 length before allocating.
Decode secrets directly into one preallocated `Zeroizing<String>` per value,
enforcing the same 4,096 UTF-8 byte limit as the C bindings. Refuse unpaired
surrogates. A replacement character changes the derived key. The original
JS strings, engine temporaries and compiler copies are outside this guarantee.
Check JS number types before exact integer conversion. Tests import the
built web package, check its generated TypeScript declarations, exercise
reference inputs, and verify that oversized strings do not grow linear memory.

## C ABI 3.1 and mobile memory

ABI 3.1 adds functions without changing any existing symbol or layout. Keep
the C header and both wrapper copies in lockstep. The ABI guard also reads
the separate Dart L1 declarations. A C unit test checks each allocation cap
against its Rust source. Byte buffers have explicit lengths, including the
two UTF-8 inputs, so an embedded NUL never discards a passphrase suffix.
Validate tag and index before narrowing them. A size query for a key or
signature returns its public length without deriving a key. Capacity failures
leave the caller's buffer untouched. Verification clears the success flag
before parsing. A status code alone cannot be treated as verification.

Secrets stay borrowed for the duration of the C call. Caller buffers must be
disjoint from outputs. Native wrappers bound and wipe their temporary copies
on success and failure. Managed strings, compiler copies and runtime storage
remain outside that guarantee. The bindings require the native library built
from the same source or a compatible ABI. New Dart entry points resolve on
first L1 use to keep ABI 3.0 usable for the existing methods. An external
consumer runs on Dart 3.0 with ffi 2.1.0. The Dart tests declare the
existing transitive `crypto` package as a development dependency to check
SHA-256 against the public fixtures. Runtime dependencies stay unchanged.

SwiftPM and Kotlin runtime tests link an optimized library from the same
checkout. Each binding compares all keys, bodies, transaction hashes and
signed transaction digests with the public fixtures. JNI bounds strings in
UTF-16 units and again in UTF-8 bytes, rejects unpaired surrogates, and
never pins JVM arrays during signing. Only length-delimited L1 calls accept
embedded NULs. Run the Kotlin suite with `-Xcheck:jni` and require executed
tests, zero skips and no JNI warnings.

## Release evidence

The WASM check builds with the publishing scope and packs the generated
directory. A fresh offline npm install with scripts disabled must resolve
`@starknetfoundation/krusty-kms-wasm`, expose the expected TypeScript types,
load the WebAssembly file and match the public vectors. Rust acceptance tests
use the crate's public API. Rehearse both package builds before a release and
follow the [release playbook](../crates-release.md). Keep #325 open until the
same version is available on crates.io and npm. Verify both registries before
telling wallets to update their pins.

## Devnet isolation

The live test builds a pinned public checkout with locked dependencies.
Only test executables depend on the node. They use the published genesis
accounts, a temporary mining cookie, loopback RPC and public BIP-39 inputs.
One genesis watchtower installs a test key using the public reference
implementation. Krusty verifies the change and signs all subsequent alerts.
Exercise four single-scheme networks and two mixed pairs. The tag 3 owner
and tag 4 guardian test different suites with equal authorization lengths.
The tag 1 owner and tag 3 guardian test both lengths. Check inclusion,
balances, nonces, active and pending keys and specific refusal codes.
Wait through one recovery and one independent transfer in the same run.
Compare activation with the block timestamp and check the canceled and
released transfer IDs separately. A monotonic timeout bounds the wait.
Terminate the node and miner on success, failure or timeout.

The fixture check rebuilds independent outputs from the same revision.
Report changes on the upstream default branch without executing that branch.
A pin update requires comparing formats, reviewing any new address or replay
semantics and rerunning the [compatibility test](../l1-wallets.md).
