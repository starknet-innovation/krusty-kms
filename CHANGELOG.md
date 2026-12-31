# Changelog

All notable changes to the published Rust crates are documented here.

## [Unreleased]

### Removed

- **Breaking:** `L1ActionBody` and `L1Transaction` in `krusty-kms`, the
  Starknet L1 body and signed transaction in the format of 4.3.0, whose body
  has a `priority`. No node reads that format. Use `L1TransactionBody` and
  `L1SignedTransaction` below.

### Added

- `L1TransactionBody` and `L1SignedTransaction` in `krusty-kms`: the body of a
  Starknet L1 transaction and the signed transaction in the network's current
  format, with a price and no priority. The body pays exactly its price. A byte
  of reserved flags, always 0, follows the version, and the metadata's length,
  two bytes, takes the place of its presence byte. Every hash differs from
  4.3.0. The other fields, the rules on them and the functions are the same,
  but for the token, the fee cap and the chain ID (under Changed). See
  `docs/design/2026-12-22-starknet-l1-price-only-body.md` and
  `docs/design/2026-12-24-starknet-l1-slip27-and-fee-cap.md`.
- `L1ChainId` in `krusty-kms`: the name of a Starknet L1 chain, 1 to 32
  characters of `A-Z`, `0-9` and `_`, with `MAINNET`, `TESTNET` and `DEVNET`.
- C ABI functions `kms_l1_authorization_len`, `kms_l1_public_key`,
  `kms_l1_address`, `kms_l1_authorize_tx` and `kms_l1_verify_tx` for Starknet
  L1 keys, addresses and transaction authorizations, and their Swift wrappers.
  The ABI minor version is 1. See
  `docs/design/2026-12-22-starknet-l1-c-abi.md`.
- JVM wrapper (`packages/kms-jvm`): `Kms.l1PublicKey`, `Kms.l1Address`,
  `Kms.l1AuthorizeTx` and `Kms.l1VerifyTx` with the `L1Scheme` enum, and their
  Kotlin functions, over the same five C functions. No change to the C ABI.
- WASM exports `encodeL1TransactionBody` and `l1TransactionHash`: the canonical
  encoding of the body of a Starknet L1 transaction and the hash
  `authorizeL1Transaction` signs, for a body given as a plain object (the
  `L1TransactionBody` of the TypeScript declarations). The object has the field
  names of the Rust `L1TransactionBody` and the types under it, with three
  exceptions the design note lists; large integers are decimal strings and the
  chain ID is its name; a transfer's `token_id` is a number, 0 for STRK; a
  field the shape does not name, and anything that is not plain data, is
  refused. See `docs/design/2026-12-21-starknet-l1-transaction-body-wasm.md`.

### Changed

- **Breaking:** every Starknet L1 key and address derived from a mnemonic or a
  BIP-39 seed changes, under all four schemes. The network's wallet convention
  moved to the structure of draft SLIP-0027: `SK.seed`, `SK.prf` and `PK.seed`
  are each the first 16 bytes of the SLIP-0021 key at
  `m / "Starknet L1 account" / <index> / <scheme label> / <input>`. The label
  is the scheme's name, with `Starknet-` before it for the two BLAKE2s schemes:
  `L1Scheme::name` does not change. The signatures of the functions do not
  change, in Rust, WASM, the C ABI, Swift or the JVM. Nothing derives the keys
  of 4.3.0 any more: `docs/migration-5.0.md` says how to reach an account made
  with them. See
  `docs/design/2026-12-24-starknet-l1-slip27-and-fee-cap.md`.
- **Breaking:** `L1AccountPolicy` has a new field, `delayed_fee_cap`, the most
  that an account's waiting transfers may have paid in fees together. It is
  the last field of an encoded policy (16 bytes), and above zero if a transfer
  triplet waits or the policy names a watcher. A policy change encoded without
  it is refused by the network. `L1_DEFAULT_DELAYED_FEE_CAP` is the network's
  value for an owner who chose none, 10,000 STRK, and
  `L1AccountPolicy::single_key` uses it. In WASM the field is a required
  decimal string.
- **Breaking:** `L1Action::Transfers` has a new field, `token_id`, the token
  that all its recipients are paid in. It is an `L1TokenId`, whose one value is
  `Strk`, and in WASM a required number, 0. It is signed. See
  `docs/design/2026-12-24-starknet-l1-slip27-and-fee-cap.md`.
- **Breaking:** the hash of a Starknet L1 transaction commits to the name of
  its chain, padded with zeros to 32 bytes, and no longer to a network number.
  `tx_hash` and the `encode` and `decode` of a signed transaction take an
  `L1ChainId`, and WASM's `l1TransactionHash` takes the name as a string, for
  example `"SNL1_TESTNET"`. The network refuses a signature on the earlier
  hash. See `docs/design/2026-12-24-starknet-l1-slip27-and-fee-cap.md`.
- Retired the repository-only Dart wrapper. The C ABI and the Swift and JVM
  packages remain available.

### Fixed

- Hardened WASM input handling and extended compatibility checks for the
  generated package. See `docs/design/2026-12-22-wallet-bindings.md`.
- Typed-data hashing hardening: `compute_typed_data_message_hash`,
  `encode_typed_data_value` and the WASM `computeTypedDataMessageHash` refuse
  a `primaryType` that is not a struct the document declares, a revision 1
  preset (`u256`, `TokenAmount`, `NftId`) or its domain type, instead of
  hashing it. starknet.js hashes the message as a struct and has no hash for
  such a document.

## [4.3.0] - 2026-12-21

### Added

- `encode_typed_data_value` returns the felt the SNIP-12 message hash commits
  to for one value of a document's message, located by a path such as
  `["legs", "2", "tree"]`: a `merkletree` root, a revision 1 `string`'s
  ByteArray hash, or any struct field, array element, merkle leaf or enum
  tuple member, matching starknet.js `typedData.encodeValue`. It refuses
  every document `compute_typed_data_message_hash` refuses (#280).

- Native Starknet Falcon multisig account and
  `krusty_kms::pq_account::multisig::FalconPolicy` for policy-bound approvals,
  signature assembly and verification. Supports up to three signatures,
  eight owners, quorum-authorized policy changes and SRC9 v2.

- `krusty-kms` feature `pq-falcon-keys`: Falcon-512 key generation alone
  (`pq_public_key` and `pq_public_key_from_seed` for scheme 2), on the
  published `fn-dsa-comm` and `fn-dsa-kgen` 0.4.0. Unlike `pq-falcon`, it
  builds from crates.io without the workspace's patched `fn-dsa-sign`, so a
  consumer that only needs public keys (a wallet's account discovery) can
  turn it on. `pq-falcon` now includes it and still adds signing. Keys are
  unchanged.

- `l1_account` in `krusty-kms`: keys and addresses for Starknet L1, the
  network whose transactions carry an SLH-DSA signature. `L1Scheme` names a
  scheme of the network: SLH-DSA-SHA2-128s and SLH-DSA-SHA2-128f, or
  SLH-BLAKE2s-128s and SLH-BLAKE2s-128f, the network's own BLAKE2s
  instantiation of SLH-DSA at the same two parameter sets. `l1_public_key` and
  `l1_public_key_from_seed` derive the key of a scheme and account index, and
  `l1_address` gives the address of a key. A key's SLIP-0021 path is one
  label, `"Starknet L1 account:" || <scheme name> || ":" || decimal(index)`,
  all printable ASCII, so
  a signer that exposes only the key of a child of the master node derives
  the same accounts. The derivation mapping is a
  compatibility contract from this release on. The address is provisional:
  it tracks the unreleased network's reference implementation and changes if
  the network's does.

- `l1_authorize_tx` and `l1_authorize_tx_from_seed` in `krusty-kms` sign a
  32-byte Starknet L1 transaction hash and return the authorization the
  transaction carries (tag, public key and signature). The context string is
  fixed, so these keys can sign nothing but a transaction authorization.
  `l1_verify_tx` checks one: `Ok(false)` for bytes that are not a valid
  authorization, an error for a tag this build does not know. Only
  `Ok(true)` is acceptance. `L1Scheme::signature_bytes`,
  `L1Scheme::authorization_bytes`, `L1_TX_HASH_BYTES` and
  `L1_MAX_AUTHORIZATION_BYTES` give the sizes.

- WASM exports of `l1_account` (#323): `l1PublicKey`, `l1Address`,
  `authorizeL1Transaction` and `verifyL1Authorization`. The scheme is its tag
  on the wire, and a key, an address, a transaction hash and an authorization
  are `0x` and lowercase hex. The WASM build is held to the same vectors as
  the native one, in
  `crates/kms/tests/fixtures/l1_account_mnemonic_vectors.json`. The
  transaction body has no WASM export yet.

- `l1_transaction` in `krusty-kms`: the body of a Starknet L1 transaction
  (`L1ActionBody`: transfers, a new policy for the account
  (`L1AccountPolicy`), or an alert, and 32 optional bytes of metadata), with
  `encode`, `decode`, `check` and `tx_hash(network)`, the hash
  `l1_authorize_tx` signs. The network's id is in the hash and not in the
  body's bytes. Encoding and decoding hold a body to the rules the network
  applies with no state and no network parameter. Among them, no transfer
  pays the sender and the recipients strictly increase as 32-byte strings,
  so none repeats. A transfer may name no recipient. A priority above the
  price is refused. The hash is BLAKE2s-256 of `u32le(10)`, `SNPQ/TX/v0`,
  the network's id and the body. The format is provisional: it tracks the network's
  unreleased reference implementation and changes if that does.

- `L1Transaction` in `krusty-kms`: a signed Starknet L1 transaction, a body
  followed by the authorizations of the sender's keys and those of its
  guardian's keys, with `encode(network)` and `decode(bytes, network)`. Each
  list has a one-byte count. The sender's has at most 12 authorizations
  and the guardian's at most 6, by strictly increasing public key (scheme
  tag, then key). A policy's guardian threshold is at most 6 as well. Both
  functions verify every authorization on the body's hash for that network:
  decoding verifies up to 18 signatures, after the bytes are found
  well-formed. They do not check
  that the keys are the sender's or the guardian's, that there are as many
  as the triplet asks for, or that the network has enabled a scheme: those
  need the network's state or parameters. A broken rule is
  `SerializationError` on encoding and `DeserializationError` on decoding;
  an authorization that does not verify is `CryptoError`. Provisional, as
  the body is.

### Changed

- The native KMS account ABI moves to version 3. Rebuild consumers with the
  matching headers and library, use the `_v3` account and proof symbols, and
  obtain opaque account handles through the wrapper factories.

- Without the Falcon features, `pq_public_key` for Falcon-512 now fails with
  "Falcon-512 key generation needs the `pq-falcon-keys` feature", and
  `sign_pq_hash` with "Falcon-512 signing needs the `pq-falcon` feature"
  (both were one message naming `pq-falcon`). Still `KmsError::CryptoError`.

### Fixed

- `compute_typed_data_message_hash` (and the WASM `computeTypedDataMessageHash`)
  hashes a selected unit enum variant (`()`) as starknet.js 10.8.0 does: the
  variant index followed by one zero, instead of the index alone. Every
  accepted document that selects a unit variant gets a new hash, which no
  longer matches `starknet-rust-core` 0.20 or any verifier that hashes the
  index alone; a variant with a payload hashes as before (#279).
- `compute_typed_data_message_hash` now hashes the SNIP-12 domain from its
  declared type, as starknet.js does: domain fields in any order, a subset of
  `name`, `version`, `chainId` and `revision`, and `felt` fields in revision 1.
  Unused empty structs are ignored, and so is an unused domain type of the other
  revision if it is a valid domain type of that revision. A message field typed
  as the domain type is still rejected. Undeclared domain values other than
  `revision` are still rejected, and digests of documents that are still
  accepted are unchanged (#276).
  **Chain binding:** the function used to require `name`, `version` and
  `chainId`, so every digest it returned was bound to a chain. Any domain
  that does not declare `chainId` (for example only `name`) now hashes, and
  that digest is not bound to any chain. The function never compared
  `chainId` with a network. Rust and WASM (`computeTypedDataMessageHash`)
  callers that relied on the old requirement must now check that the domain
  declares `chainId` equal to the active chain's ID before signing.

- `compute_typed_data_message_hash` now rejects some documents it used to hash,
  which starknet.js either rejects or could hash differently: a `types` entry
  named after a built-in or preset type (such as `felt`, `u256` or `enum`),
  ending in `*` (such as `felt*`) or with leading or trailing whitespace, a
  numeric revision `0`, and an explicit `null` domain `name`, `version` or
  `chainId` (#276).

- `compute_typed_data_message_hash` also refuses SNIP-12 documents the pinned
  parser reads differently from starknet.js, instead of returning a hash the
  dapp cannot verify (#275):
  - a declared type whose name is empty, ends in `*`, contains `(`, `)` or
    `,`, or has surrounding whitespace;
  - a type or field name containing `"`, `\`, a control character, U+2028,
    U+2029 or a character above U+FFFF;
  - a field name containing `:`, `(`, `)` or `,` (hardening);
  - an enum variant type with spaces around its parts, such as `(felt, felt)`;
  - on revision 0, a reference to `u256`, `TokenAmount`, `NftId` or `enum`, or
    an enum definition, all of which exist only in revision 1.

- Typed-data hashing hardening: `compute_typed_data_message_hash` and the WASM
  `computeTypedDataMessageHash` refuse some string values that starknet.js
  10.8.0 encodes differently (or that 10.x and 11.x encode differently from
  each other), and JSON numbers that are not integers of at
  most 2^53 - 1 in magnitude, instead of hashing them. A `selector` value of
  `__default__` or `__l1_default__` is now hashed from its name, as
  starknet.js does, instead of as zero. Numeric felt and shortstring values
  and hex `selector` values must be below the field prime; `ContractAddress`
  and `ClassHash` values must be plain decimal or `0x` hex below it. The
  members of `u256`, `TokenAmount` and `NftId` values are checked the same
  way. A document may declare at most 128 types. Digests of other documents
  that are still accepted are unchanged (#333).

## [4.2.0] - 2026-12-09

### Added

- `verify_nostr_event` in `krusty-kms` checks only a signed Nostr event's id
  and BIP-340 signature, and returns the verified id. A caller can now tell a
  forged gift wrap from an authentic one that `open_nostr_application_data`
  rejects because it is not for this key or does not decrypt or parse.

### Changed

- `open_nostr_application_data` and `open_nostr_application_data_with_metadata`
  now return `DeserializationError("Invalid Nostr event")` for malformed gift
  wrap JSON, instead of a `JsonError` that quoted the relay-supplied input. A
  NIP-44 payload that is not valid base64 now returns a fixed
  "Invalid NIP-44 payload" message.

## [4.1.0] - 2026-12-07

### Added

- Post-quantum account signers in `krusty-kms` (`pq_account`) for the Bramble
  post-quantum account contract: `pq_public_key`, `sign_pq_hash` (and their
  `_from_seed` forms) and `verify_pq_hash`, for scheme 1, SLH-DSA-128s with
  BLAKE2s (non-standard, not FIPS 205 conformant), and scheme 2, Falcon-512
  with the standard SHAKE-256 hash-to-point (`fn-dsa` 0.4.0, pinned, with a
  small vendored patch to `fn-dsa-sign`; key generation and signing need the
  new `pq-falcon` feature).
  Keys come from the BIP-39 seed through SLIP-0021, per scheme and account
  index, and share nothing with the Stark keys. Both signers are deterministic
  and output the contract's felt layout. WASM: `pqPublicKey`, `signPqHash`
  and `verifyPqHash`. Vectors in `crates/kms/tests/fixtures/pq_account_vectors.json`.
- Secret-returning derivation in `krusty-kms`:
  `derive_secret_key_with_coin_type`, `derive_argent_legacy_secret_key`,
  `derive_stark_secret_key_from_eth_key`, `grind_secret_key`,
  `fold_strk20_secret_viewing_key` and
  `derive_scoped_strk20_secret_viewing_key` return a `SecretFelt`, and
  `derive_nostr_secret_key` returns `Zeroizing<[u8; 32]>`. They derive the
  same keys as `derive_private_key_with_coin_type`,
  `derive_argent_legacy_private_key`, `derive_stark_from_eth_key`,
  `grind_key`, `fold_strk20_viewing_key`,
  `derive_scoped_strk20_viewing_key` and `derive_nostr_private_key`, whose
  `Felt` and `[u8; 32]` results are `Copy` and leave a copy of the key that
  cannot be wiped. Prefer the new functions; the older ones are unchanged.
- `sign_stark_hash_with_public_key` in `krusty-kms` signs for a caller that
  already holds the public key. It does not recompute the key from the private
  key; it checks the new signature under the supplied public key instead and
  fails if it does not verify. That catches a key passed by mistake but does
  not prove the public key belongs to the private key. `(r, s)` equals what
  `sign_stark_hash` returns.

### Changed

- STRK20 viewing-key reduction and folding (`derive_strk20_viewing_key`,
  `fold_strk20_viewing_key` and the scoped derivation) use fixed-size
  `crypto-bigint` integers in wiped buffers, with no branch on the key in
  the reduction and fold, instead of heap-allocated `num-bigint` values. The
  surrounding hashing and `Felt` conversions are still not constant-time. The
  derived keys are unchanged.
- `StarkCurve::mul_generator` and `StarkCurve::mul` in `krusty-kms-crypto` now
  document that they are not constant-time for a secret scalar: timing reveals
  the number of low zero bits. Behavior is unchanged.
- Account discovery in `krusty-kms` holds each derived private key in a
  `SecretFelt` while it builds candidates.
- Typed-data hashing computes each SNIP-12 type hash once per document
  instead of once per value of the type. Message hashes are unchanged.

### Security

- `compute_typed_data_message_hash` and the WASM `computeTypedDataMessageHash`
  reject typed data in which a type declares the same field or variant name
  twice.
- `compute_typed_data_message_hash` and the WASM `computeTypedDataMessageHash`
  reject typed data whose envelope, domain or declared type members are
  written as JSON arrays of their fields instead of JSON objects.
- The crates require `serde_json` 1.0.157 or later, addressing
  [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html)
  and [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html).

### Fixed

- `BoundedHttpTransport` refuses a JSON-RPC batch response that does not
  answer every request exactly once. A batch with a missing entry returns
  `BoundedHttpTransportError::Json`, and one that repeats an id returns
  `UnexpectedResponseId`. Before, the remaining responses were returned in
  order and `Provider::batch_requests` paired them with the wrong requests.

## [4.0.0] - 2026-11-24

Key and address derivation is unchanged from 3.x. Read the
[4.0 migration guide](docs/migration-4.0.md) before upgrading.

### Added

- `decrypt_private_key_bounded` for untrusted direct-key metadata and the WASM
  `decryptPrivateKeyHighCost` export for deliberate legacy recovery. The
  default direct-key scrypt ceiling is available as `DEFAULT_SCRYPT_N_MAX`.
- `encrypt_for_auditor_with_context` and `decrypt_as_auditor_with_context`
  produce and read the pinned Tongo 1.3.2 audit-hint format. The client exposes
  both possible Cairo/legacy decodings through `AEBalance::candidates` because
  a sender-chosen nonce can make the wire layouts overlap.
- WASM errors created from `WasmError` now expose their documented `code`
  property alongside `message` for programmatic handling.

### Changed

- **Breaking:** Direct `encrypt_private_key` rejects scrypt N above 2^18, and
  default WASM `decryptPrivateKey` rejects older high-cost N with a
  serialization error that names `decryptPrivateKeyHighCost`. Trusted Rust
  callers can still use legacy `decrypt_private_key` to recover keys with N up
  to 2^20.
- **Breaking:** Direct decryption requires the public `EncryptedKey.salt` field
  to contain exactly 16 bytes. `encrypt_keystore` and WASM `encryptKeystore`
  reject native plaintext over 4096 bytes; v3 imports reject N·r·p above 2^21
  even when the memory footprint alone is within the old ceiling.
- **Breaking:** Direct private-key encryption caps plaintext at 1 MiB minus the
  16-byte authentication tag; direct decryption caps ciphertext at 1 MiB. Both
  keystore imports reject JSON over 1 MiB before parsing, and check encoded
  salt length before decoding it.
- **Breaking:** WASM `decryptPrivateKey` throws an `Error` with a `code` (for
  malformed hex, `SERIALIZATION_ERROR` and a message starting
  "Serialization error: ") instead of a bare string such as
  `"Invalid nonce hex: …"`. Code that checks `typeof error === "string"` or
  matches the old text must change.
- **Breaking:** WASM scrypt-N inputs must be exact JavaScript numbers; numeric
  strings that wasm-bindgen previously coerced are rejected with a structured
  `SERIALIZATION_ERROR`.
- **Breaking:** Tongo auditor-enabled operations now produce the pinned Tongo
  1.3.2 audit hint format, including HKDF context, authenticated plaintext, and
  Cairo `u512`/`u256` limb order. The shared serializer and C ABI emit the
  corrected Cairo layout for identical input bytes. Historical Krusty hints
  remain readable when callers try both `AEBalance` byte candidates and the
  relevant decryptor; they are not Tongo 1.3.2 audit hints. The event reader
  now decodes Cairo limb order, so the same wire bytes can yield a different
  `ciphertext`/`nonce` pair than 3.x; `AEBalance` records which layout it used.
- **Breaking:** `krusty-kms-client`'s `nats` feature depends on `async-nats`
  0.53. `NatsMultisigCoordinator::new` takes an `async_nats::Client` from that
  version, and `NatsMultisigCoordinator::connect` inherits its stricter TLS and
  discovered-server verification.

### Deprecated

- `encrypt_for_auditor`, `decrypt_as_auditor`, `encrypt_audit_hint` and
  `decrypt_audit_hint` retain the legacy Krusty format. Use
  `encrypt_for_auditor_with_context` and `decrypt_as_auditor_with_context` for
  Tongo operations. Builds with `-D warnings` will flag remaining calls.

### Security

- Wipe scrypt's B, V and T scratch buffers after key derivation, including
  failed decryption, while preserving the locked scrypt output format.
- Bound new direct scrypt encryption and default WASM decryption to the same
  256 MiB budget as imported keystores, and cap v3 keystore total work.
- `async-nats` 0.52 stops a received header value containing a line break from
  panicking the connection task, which any publisher on a subscribed subject
  could trigger. 0.53 fixes how the client decides to use TLS and which
  discovered cluster servers it trusts.

## [3.2.0] - 2026-11-23

### Added

- `selector_from_name` (entrypoint selector from a name: the plain
  `starknet_keccak`, as starknet.js computes it, with no `__default__` special
  case) and `verify_stark_signature` (Stark ECDSA verification under an
  x-coordinate public key) in `krusty-kms`. Both are keyless. Verification
  returns `Ok(())` only for a valid signature and rejects a zero hash. It
  verifies the given felt directly, so callers must recompute the hash from
  the signed data and never take it from untrusted input. Signatures are
  malleable, so count signers by public key.

### Security

- Update the workspace lockfile to `url` 2.5.9, addressing
  [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).

## [3.1.0] - 2026-11-15

Adds PQB support to the WASM npm package for wallet integrations, with opaque
Rust-owned vault/request handles and built-package compatibility checks.

### Added

- Opaque WASM PQB vault/request handles for derivation, public material,
  transaction-bound selected disclosure and strict deposit PSBT signing. Callers
  must durably journal before authorization. Native PQB vaults cache immutable
  public material across operations. See [integration](docs/pqb-wasm.md).

## [3.0.0] - 2026-11-14

Major release correcting Argent legacy derivation for Ethereum keys with leading
zero bytes. This changes deterministic keys for affected inputs; follow the
[2.0 to 3.0 migration guide](docs/migration-3.0.md) before upgrading a wallet.
Also adds PQB vault primitives, Nostr envelope metadata and mnemonic entropy
encoding, with input-validation and secret-memory hardening. PQB remains
a research construction; callers own exposure journaling, funding checks and
puzzle verification. No real PQB solve or on-chain spend was validated by Krusty.

### Added

- `krusty_kms::pqb` provides fixed-profile PQB vault derivation, public locking
  scripts and grinder points, transaction-bound selective disclosure, legacy
  SIGHASH_ALL co-signing and strict P2WPKH deposit PSBT signing. Seeds and
  private keys stay inside the vault. One-time exposure journaling and grind
  verification remain the caller's responsibility.

- `krusty_kms_crypto::range::validate_bit_size` exposes the shared
  `1..=128` range-proof width check to callers.
- `krusty_kms::mnemonic_from_entropy(entropy)`, which encodes caller-supplied
  BIP-39 entropy as a phrase returned in a `Zeroizing<String>`. The C ABI's
  `kms_generate_mnemonic_from_entropy` now goes through it.
- `open_nostr_application_data_with_metadata` and `OpenedNostrApplicationData`
  return the verified gift-wrap id, rumor id and rumor `created_at`, so callers
  can reject replays. WASM `openNostrApplicationData` adds `wrapId`, `rumorId`
  and `createdAt` to its JSON result. `createdAt` is a decimal string to
  preserve the full timestamp when parsed by JavaScript.

### Changed

- **Breaking:** `derive_argent_legacy_private_key` and
  `derive_stark_from_eth_key` strip leading zero bytes from the Ethereum key
  before re-seeding BIP-32, matching Argent X. Affected valid inputs produce a
  different key from 2.0.0. The WASM Argent legacy exports and ArgentLegacy
  discovery candidates inherit this change. Preserve access to accounts created
  with Krusty 2.0.0 using the migration guide; upgrading does not move funds.
- `compute_total_randomness(&[])` now returns an invalid-width error instead
  of `Ok(Felt::ZERO)`.

### Security

- Update the workspace lockfile to `quinn-proto` 0.11.19 and `quinn-udp`
  0.5.16, addressing RUSTSEC-2026-0523, RUSTSEC-2026-0524 and
  RUSTSEC-2026-0538 in the optional QUIC dependency chain.
- Reject range-proof widths outside `1..=128` before generating randomness or
  indexing commitments.
- Wipe internal copies of secrets: the RFC 6979 signing nonce, the scalar
  bytes in `StarkCurve` multiplication, the bytes compared by `SecretFelt`'s
  `PartialEq`, and the intermediate string in `SecretFelt::expose_secret_hex`.
  `generate_mnemonic` builds the phrase without reallocating, so no partial
  phrases are freed unwiped. No API change.

- Nostr signing (`sign_nostr_event_id`, `sign_nostr_message`, and so gift-wrap
  seals and wraps) verifies each BIP-340 signature before returning it, as
  BIP-340 recommends against fault injection. Signatures are unchanged.
- Opening a Nostr gift wrap no longer returns `serde_json` errors that can
  quote decrypted seal or rumor JSON; malformed inner events get fixed
  messages.
- `chacha20` is built with `zeroize`, so the cipher state holding each NIP-44
  message key is wiped on drop.

- `mnemonic_to_seed` computes PBKDF2-HMAC-SHA512 in buffers that are wiped,
  over the canonical phrase and an NFKD passphrase built in a wiped buffer,
  instead of calling `bip39`'s `to_seed`, which leaves its HMAC key pads and
  hash states on the stack. Seeds are unchanged.
- `generate_mnemonic`, `mnemonic_from_entropy`, `validate_mnemonic` and
  `mnemonic_to_seed` perform a best-effort 32 KiB stack overwrite after
  `bip39` returns. Control-backed native/WASM probes check the observed
  entropy, entropy-bit and word-index remnants on their recorded builds.
  Calls require additional stack headroom; coverage is compiler-dependent.
- `bip39` is built without `std`, which in 3.0.0 also enabled `serde` and made
  `bip39::Mnemonic` serializable.
- Gateway operation errors retain at most 1 KiB of provider-controlled detail
  and release oversized backing allocations before entering the operation
  store, limiting memory growth from repeated RPC failures.

### Fixed

- WASM TypeScript declarations again accept explicit `null` for optional
  discovery indices, mnemonic word count, balance search limit, and proof
  bit-size property, matching runtime behavior and the pre-validation API.
- `generate_mnemonic` returns `KmsError::CryptoError` when the OS entropy
  source fails instead of panicking, which aborted `panic = "abort"` hosts and
  trapped the WASM instance.

## [2.0.0] - 2026-11-07

Major release. It carries one breaking WASM input change and removes the
ignored `CachePolicy::max_entries`. Internal `krusty-kms-*` dependency
requirements move to `2.0.0`.

### Added

- `krusty_kms_domain::CachePolicy::with_ttl(ttl_ms, stale_while_revalidate_ms)`.

### Removed

- **Breaking:** `CachePolicy::max_entries` and `CachePolicy::new`. The
  gateway's snapshot cache ignores per-request `max_entries` and uses a
  process-global ceiling, so the field had no effect. Build policies with
  `CachePolicy::with_ttl`.

### Changed

- `CachePolicy` keeps the oracle v1.0 wire shape, so the protocol version
  stays 1.0. It still serializes `"max_entries": 1`, so 1.0 gateways, which
  require the field and reject `0`, accept 2.0 clients. Deserialization
  ignores the field, so 2.0 gateways accept 1.x clients that send any value,
  including `0`, or omit it.

### Security

- **Breaking:** `krusty-kms-wasm` now reads unprefixed felt digits as decimal
  across calldata compilation, transaction and typed-data hashes, account
  addresses, signing, hashing, points, and proofs. Previously most of these
  paths read `"1000"` as hexadecimal `0x1000`, as `isValidFelt` and
  `isValidStarkPrivateKey` documented, while `encodeFelt` read it as decimal.
  Digit-only inputs that callers meant as hex now silently produce different
  values. Unprefixed hexadecimal text is rejected; add `0x` when hexadecimal
  is intended. Decimal values outside the Stark field are also rejected.
- `sign_nostr_message` (also WASM `signNostrMessage` and gateway raw Nostr
  signing) now signs the supplied bytes directly with BIP-340 and zero
  auxiliary randomness, as documented. Previously it signed
  `SHA-256(message)`, so standard BIP-340 verifiers rejected its signatures
  over the original bytes. Signatures for the same input change; callers that
  need the former signature must hash the message before passing it in.
- SNIP-12 typed-data hashing now matches starknet.js 10.8.0 for decimal `i128`
  values, legacy domain revision fields, domain primary types, hexadecimal
  selectors, and uppercase `0X` felts. Signatures for hexadecimal selectors
  and uppercase felts change to the interoperable message hash.
- `sign_bitcoin_psbt_inputs` now refuses a listed input that already carries
  a partial signature whose sighash byte is not `SIGHASH_ALL`, even when the
  input declares no `PSBT_IN_SIGHASH_TYPE`. Such PSBTs were previously
  signed. Unlisted inputs keep the BIP-174 rule that a partial signature
  matches the declared type when one is present.

## [1.0.0] - 2026-11-05

First stable release. From 1.0.0 on, the published crates follow semantic
versioning: a breaking change to a public Rust API requires a new major
version. This release removes every `#[deprecated]` Rust API, so none of
them is carried into the stable line.

### Changed

- **Breaking Rust API (audit M-2):** JSON-RPC response bodies are now capped
  at 16 MiB (`DEFAULT_MAX_RPC_RESPONSE_BYTES`), so a hostile or compromised
  RPC endpoint can no longer exhaust memory with one oversized reply within
  the timeouts. `krusty-kms-wallet-api` adds `BoundedHttpTransport`, which
  streams each body and stops at the cap, and the alias
  `StarknetRpcClient = JsonRpcClient<BoundedHttpTransport>`.
  `krusty_kms_client::create_provider` returns `StarknetRpcClient`, and every
  public field, constructor and parameter that took
  `JsonRpcClient<HttpTransport>` now takes `StarknetRpcClient`: `Tx`,
  `Wallet`, `TongoContract`, `Erc20`, `Staking`, `TongoEventReader`,
  `Multisig`, `Account` and `StarknetGatewayBackend`. Build
  providers with `create_provider`, or with
  `JsonRpcClient::new(BoundedHttpTransport::new(url))`; raise the cap with
  `with_max_response_bytes`. A refused body is described as
  `provider transport error: response exceeds <limit> bytes`.
  `krusty-kms-client` re-exports the new types.

### Removed

- **Breaking Rust API:** `krusty_kms::eth_signer::felt_to_u256_pair`, deprecated
  in 0.15.0, is removed. A `Felt` cannot hold a 256-bit secp256k1 coordinate.
  Use `EthSigner::public_key_calldata()` for account calldata, or
  `EthCoordinate::to_u256_pair()` on the values `EthSigner::public_key_xy()`
  returns.
- **Breaking Rust API:** `ArgentAccount::with_class_hash` is removed. For a
  class hash it did not recognise, it silently assumed the v0.4.0
  constructor layout, which can produce an address that can never be
  deployed. Use `ArgentAccount::try_with_class_hash`, which rejects unknown
  class hashes, or `ArgentAccount::with_class_hash_and_layout` to state the
  layout.
- **Breaking Rust API:** `krusty_kms_client::decrypt_cipher_balance_with_default_limit`,
  deprecated since 0.3.0, is removed. Call
  `decrypt_cipher_balance_with_limit(key, cipher, DEFAULT_DECRYPT_SEARCH_LIMIT)`
  for the same behaviour.

### Fixed

- Tongo event parsing now restores all 24 nonce bytes from serialized audit
  hints, so auditors can decrypt hints emitted by `Transfer`,
  `BalanceDeclared`, and `TransferDeclared` events.
- `krusty_kms_domain::HexBytes` accepts the empty string (and a bare `0x`)
  as the encoding of zero bytes, so `HexBytes::from_bytes(&[])` now
  round-trips through `parse` and serde instead of failing to deserialize.

## [0.16.0] - 2026-11-05

### Changed

- **Breaking Rust API:** `EthSigner::public_key_xy()`, deprecated in 0.15.0
  because it reduced each coordinate modulo the Stark prime, is no longer
  deprecated and now returns two `krusty_kms::EthCoordinate` values holding
  the exact secp256k1 coordinates instead of reduced `Felt` values. Use
  `to_bytes_be()` for raw bytes or `to_u256_pair()` for `(low, high)` calldata
  limbs. `public_key_calldata()` remains available with unchanged behavior and
  now delegates to `public_key_xy()`. This is why 0.16.0 is a minor release:
  `cargo-semver-checks` does not flag a changed return type on an inherent
  method.
- Still deferred from 0.15.0: the deprecated `felt_to_u256_pair` is not
  removed yet, and `krusty-kms-client` RPC response bodies are still bounded
  by timeout only (audit M-2). The 0.15.0 notes said both would land in
  0.16.0. Both are breaking changes and are planned before 1.0.0.

### Fixed

- `krusty-kms-domain::HexBytes::parse` now accepts the empty string (and a
  bare `0x`) as the canonical encoding of zero bytes, so values built with
  `HexBytes::from_bytes(&[])` round-trip through `parse` and serde instead of
  failing to deserialize.
- `Tx::wait`, `Tx::receipt` and `Tx::raw_receipt` in `krusty-kms-wallet-api`
  (re-exported by `krusty-kms-client`) no longer embed the RPC endpoint URL,
  and so any API key in its path or query, in their error text when a
  provider request fails at the transport level. The endpoint-safe
  classifier the client already used is now
  `krusty_kms_wallet_api::provider_error_message` / `rpc_error`, shared by
  `Tx`, the client's wallet, ERC-20 and staking read paths.
- Public-key strings are validated as 128 ASCII hex digits before they are
  split, so a 128-byte string holding a multi-byte character is an error
  instead of a panic: `deserializePublicKey` and every proof generator in the
  WASM package return an error (a panic on wasm32 traps the module), the C
  ABI proof functions return `KMS_ERR_INVALID_INPUT` instead of
  `KMS_ERR_INTERNAL`, and `krusty_kms_common::utils::parse_public_key_hex`
  returns `InvalidPublicKey`. New
  `krusty_kms_common::utils::parse_prefixed_public_key_hex` is the strict
  `0x` + 128-digit parser those boundaries share; their wrong-length and
  non-hex error messages are now its messages.
- CI and the npm publish workflow install the `wasm-bindgen` CLI from
  crates.io at the `wasm-bindgen` version in `Cargo.lock` and run `wasm-pack`
  with `--mode no-install`, so the published WASM package is no longer
  generated by an unverified prebuilt binary downloaded from GitHub releases.

## [0.15.0] - 2026-11-04

### Added

- Add Bitcoin mainnet P2WPKH support to `krusty-kms`:
  `derive_bitcoin_p2wpkh_keypair` (BIP-84, `m/84'/0'/account'/change/index`),
  `sign_bitcoin_psbt_inputs` (BIP-174 version 0, BIP-143 SIGHASH_ALL) and
  `sign_bip322_simple` (`smp`-prefixed, or unprefixed with
  `Bip322Encoding::LegacyUnprefixed`), with WASM bindings
  `deriveBitcoinP2wpkhKeypair(mnemonic, account_index: number, change: number,
  address_index: number, passphrase?)`, `signBitcoinPsbtInputs(private_key,
  psbt_base64, input_indices: number[])` and `signBip322Simple(private_key,
  address, message, legacy_unprefixed?: boolean)`. WASM indices must be exact
  integers and `input_indices` a plain array, so no number wraps into another
  key or input. A PSBT input is signed only
  when its `witness_utxo` pays the key's P2WPKH script and matches the output
  of its full `non_witness_utxo`; every other byte of the PSBT is kept, and
  nothing is finalized. A PSBT is refused unless every field matches the key
  and value format BIP-174 defines and its transactions follow Bitcoin Core's
  deserialization rules. Signatures are low-S and ground for low R the way
  Bitcoin Core does, so each is at most 71 bytes with its sighash byte.
  `bitcoin_hashes` (for RIPEMD-160) and `ecdsa` (for RFC 6979 additional
  data), already in the graph through `bip39` and `k256`, become direct
  dependencies.

- `krusty-kms` and the WASM package implement the `QSB-HORS-v1` profile of
  the draft BIP "QSB Wallet Secret Management" for Quantum Safe Bitcoin
  vaults: `derive_qsb_commitments` / `deriveQsbCommitments` (300 HASH160
  commitments and their root), `qsb_reveal_digest` / `qsbRevealDigest`
  (`B` and `D` from a strictly parsed legacy transaction `T`), and
  `reveal_qsb_preimages` / `revealQsbPreimages` (exactly the 15 requested
  preimages). None of them exposes the derivation key or a full secret set;
  the caller keeps the disclosure journal. Enables `sha2`'s `zeroize`
  feature in `krusty-kms`, so SHA-2 hash states wipe themselves on drop;
  HASH160's RIPEMD-160 comes from the existing `bitcoin_hashes` dependency.

### Security

- `krusty-kms`: `EthSigner::public_key_calldata` returns the OZ Ethereum
  account constructor calldata `[x_low, x_high, y_low, y_high]` straight from
  the SEC1 public key. `EthSigner::public_key_xy` and `felt_to_u256_pair`
  are deprecated: a secp256k1 coordinate is 256 bits, and both reduced it
  modulo the Stark prime, so the calldata they produced was wrong for almost
  every key and the address derived from it undeployable. They are unchanged
  and will be removed in 0.16.0.
- `krusty-kms-cabi`: `kms_encode_transfer_calls` now emits the Cairo
  `Transfer` struct in the contract's order, starting with `from` and `to`
  and carrying both `hintTransfer` and `hintLeftover`, the layout
  `krusty-kms-client` already used. The previous calldata started at
  `transferBalance` with one hint, so every transfer built through the C ABI
  (and the Swift, JVM, Dart and C wrappers) reverted on chain. **Parameter
  change:** the JSON now requires `sender_public_key`, `recipient_public_key`,
  `hint_leftover_ciphertext_hex` and `hint_leftover_nonce_hex`; the old
  shape is rejected with `KMS_ERR_JSON` instead of encoding a bad call.
- `krusty-kms` native (v1) keystores are now subject to the same 256 MiB
  scrypt memory ceiling as v3 keystores: `decrypt_keystore` rejects a
  crafted `n` (up to 2^20, a 1 GiB allocation with the format's fixed
  `r = 8`) before any KDF work, and both `decrypt_keystore` and
  `decrypt_ethers_keystore` reject a `kdfparams.salt` longer than 128 bytes.
  Keystores written by `encrypt_keystore`, ethers.js and geth are unaffected.
  **Behaviour change:** `encrypt_keystore` and WASM `encryptKeystore` reject
  `scrypt_n` above 2^18 (the ceiling with the format's `r = 8`) instead of
  writing a keystore that `decrypt_keystore` would then refuse.
- `krusty-kms-client` (`nats` feature): `NatsMultisigCoordinator::subscribe`
  rejects a message payload above 1 MiB, the HTTP coordinator's existing
  response cap, before parsing it, and both the NATS and HTTP `publish`
  refuse an envelope that serializes above that cap, since no receiver
  running this SDK would accept it. The transport buffer of one oversized
  frame is still allocated by `async-nats`, which has no receive-side cap.
- `krusty-kms-oracle` reads `KRUSTY_ORACLE_REQUIRE_CONFIRM` trimmed and
  case-insensitively and fails closed: only `0`, `false`, `no`, `off`, `n`,
  `disabled` or an empty value leave the confirm gate off, and any other
  value (`True`, `Yes`, `on`, `enabled`, `y`, a padded `1`, or an
  unrecognised spelling) turns it on. Previously only the exact literals
  `1`, `true`, `TRUE`, `yes` and `YES` enabled it and everything else
  silently disabled a control the operator believed was set.
- Deferred from the same audit (M-2): `krusty-kms-client` RPC response
  bodies remain bounded by timeout only (10 s connect, 15 s read, 30 s
  total), not by size, until 0.16.0, where a bounded
  `JsonRpcTransport` can change the public `JsonRpcClient<HttpTransport>`
  type. See `docs/design/2026-11-04-audit-medium-input-bounds.md`.
- `krusty-kms` BIP-32 derivation and Stark key grinding keep private keys,
  chain codes, and intermediates in wiped fixed-size types (`k256` scalars,
  `crypto-bigint` integers, `Zeroizing` arrays) instead of `BigUint` and
  `Vec`. HMACs with secret keys or messages (the BIP-32 master key and child
  keys, NIP-44's HKDF and MAC) use a crate-internal HMAC whose padded key and
  SHA-2 states are wiped, which the `hmac` crate cannot do. `sha2`'s `zeroize`
  feature is now enabled, and Bitcoin BIP-84 derivation uses the same wiped
  HMAC. Derived keys and every public API are unchanged.
  Copies made by the compiler, dependency internals (`bip39`'s PBKDF2,
  scrypt, RFC 6979), and JS strings are not wiped.
- `krusty-kms-wasm` wipes owned passphrases when a call returns, and a private
  key rejected by the `WasmKeypair` or `WasmStarkXOnlyKeypair` constructor.
- `krusty-kms-wasm` takes every other secret argument (mnemonics, private
  keys, passwords, seeds, symmetric keys, plaintexts, scalars, and STRK20
  viewing-key signatures; 39 exports) as an owned string and wipes it when the
  call returns, as well as the key parsed from it. Hex keys and seeds are
  decoded into fixed, wiped buffers instead of a growing `Vec`. The TypeScript
  API, accepted inputs, and error messages are unchanged. The JS strings, a
  partial copy left when a non-ASCII string is re-allocated, and returned
  secrets are not wiped.

## [0.14.0] - 2026-10-28

### Security

- `krusty-kms-client` and `krusty-kms-gateway` pin the V3 `tip` on every
  signed invoke and deploy-account transaction. Left unset, `starknet-rs`
  fetched the pending block from the RPC and signed its median tip, and a tip
  is paid in full per unit of L2 gas, so a hostile RPC could add an unbounded
  fee term even under a `ResourceBoundsCeiling`. The tip is now the ceiling's
  new `max_tip` field (set with `ResourceBoundsCeiling::with_max_tip`, default
  zero) or `krusty_kms_common::fee::DEFAULT_TIP` (zero) without a ceiling.
  `ResourceBoundsCeiling::new` and every existing signature are unchanged;
  serialized ceilings without `max_tip` deserialize with a zero tip.
  **Behaviour change:** transactions signed without a ceiling bid no priority
  fee instead of the network median; configure a ceiling to bid one. Fee
  estimates are unchanged: `starknet-rs` always estimates with a zero tip, so
  a ceiling that bids one adds `l2_gas_consumed × max_tip` on top of the
  estimate (now documented on `Wallet::estimate_fee` and
  `estimate_deploy_fee`).
- `Cargo.lock` moves `rustls-webpki` to 0.103.16 and `webpki-roots` /
  `webpki-root-certs` to 1.0.10, clearing RUSTSEC-2026-0381, -0382 and -0383
  (bundled roots and verification accepting distrusted emSign intermediates)
  in the RPC and NATS TLS paths. No other dependency changes.
- `Cargo.lock` moves `crypto-bigint` to 0.7.10, `ctutils` to 0.4.6, and
  `tokio` to 1.54.1, clearing RUSTSEC-2026-0387 (timing variability in
  `crypto-bigint` operations meant to be constant-time), RUSTSEC-2026-0385
  (non-constant-time `ctutils` masks), and RUSTSEC-2026-0386 (`tokio`
  `AsyncFd` constructors). `crypto-bigint` 0.7.6 through 0.7.8 are yanked,
  so 0.7.10 is the patched release `cargo-deny` accepts; it requires
  `ctutils` 0.4.6. The workspace floors move with those versions. The
  `tokio` bump also refreshes `libc`, `mio`, `socket2`, and `tokio-macros`,
  and drops the unused `windows-sys` 0.60 copy.

## [0.13.0] - 2026-10-07

### Changed

- `krusty-kms-wallet-api`, `krusty-kms-gateway` and `krusty-kms-client` depend
  directly on the starknet-rust sub-crates instead of its umbrella, removing
  the unused contract and macro crates. Upgrade that family and the crypto
  alias to 0.20.0, with signers' optional Ethereum keystore support disabled.
  A workspace build compiles 283 units instead of the original 337.
  **Rust compatibility:** consumers passing upstream core/provider/account/
  signer types must upgrade to 0.20.0 too. HTTP batch errors retain only the
  numeric error code, and invalid response IDs use the existing redacted
  transport classification. Krusty's own keystore API remains available.
  The excluded Controller adapter also uses 0.20.0 core/provider types at
  the shared wallet API boundary; its upstream SDK resolver blocker remains.
- `krusty-kms` and `krusty-kms-wasm` read OS entropy with `getrandom::fill` and
  no longer depend on `rand` or `rand_core`. `rand::rngs::SysRng` was a
  re-export of `getrandom::SysRng`, which calls the same function, so the
  entropy source is unchanged.
- WASM `randomFelt` throws a JS error when OS entropy is unavailable, as
  `randomBytesHex` already did, instead of panicking at the WASM boundary.
  Rust callers of `krusty_kms_wasm::random_felt` now get a `Result`.

## [0.12.1] - 2026-10-01

### Security

- The WASM keypair types (`WasmKeypair`, `WasmStarkXOnlyKeypair`,
  `WasmNostrKeypair`) zeroize the private-key string they own when they are
  dropped, which is what `free()` and the JS garbage-collection finalizer do.
  Freed keypairs previously left the key's bytes in WASM linear memory until
  the allocator reused them. The temporary copy made by each `private_key`
  getter read, and the JS string it returns, are still not wiped.

## [0.12.0] - 2026-09-25

### Added

- Add a registry of known account classes labelled by role
  (`known_account_classes`, `lookup_account_class`, `deployment_classes`,
  `implementation_classes`, `KnownAccountClass`, `AccountFamily`, `ClassRole`,
  `ConstructorShape`). A **deployment** class fixes an account's address and
  is the one to derive from; an **implementation** class is what an upgraded
  account runs and the one to accept when signing. Every entry names the
  vendor listing it was checked against, and its constructor calldata
  convention as an object (`shape`, `fromSeed`, `withGuardian`,
  `inputsOutsideSeed`): the convention varies by class version and by whether
  a guardian is set, and neither is inferable from the class hash. Roles are
  `Deployment` (fixes the address), `Implementation` (what an account's
  address reports on chain, to accept when signing) and `ProxyTarget` (a class
  a proxy delegates to, which no address reports), listed by
  `deployment_classes`, `implementation_classes` and `proxy_target_classes`.
  The Argent Cairo 0 proxy is both a deployment and an implementation class,
  since an unupgraded Cairo 0 account reports the proxy's hash; the classes it
  delegates to are proxy targets. WASM: `getAccountClassRegistry()`.
- Add the missing Braavos classes: the v1.0.0 base (deployment) class
  `BraavosAccount::BASE_CLASS_HASH_V100` and the v1.1.0 / v1.2.0 account
  implementations (`ACCOUNT_CLASS_HASH_V110`, `ACCOUNT_CLASS_HASH_V120`), with
  `BraavosAccount::known_classes`, `deployment_class_hashes`,
  `implementation_class_hashes`, `is_implementation_class_hash` and
  `try_with_class_hash`. Discovery now emits one Braavos candidate per base
  class, so accounts created under Braavos v1.0.0 are found.
- Add Argent v0.5.0 (`ArgentAccount::CLASS_HASH_V050`), which keeps the
  v0.4.0 constructor. Discovery tries every known Argent Cairo 1 class under
  direct derivation too, not only v0.4.0. The Cairo 0 proxy pattern moves to
  `ArgentCairo0` with its class hashes, `initialize` selector and calldata.
- Add `inspect_deployment(class_hash, salt, constructor_calldata)` and
  `ArgentConstructorLayout::decode`. Given the `DEPLOY_ACCOUNT` fields of an
  account, they state whether a seed can reproduce it (`Derivability::FromSeed`)
  or why not (`Guardian`, `NonStarknetOwner`, `SaltNotPublicKey`,
  `ImplementationClass`, `ProxyTargetClass`, `UnknownProxyImplementation`,
  `UnexpectedConstructorCalldata`). They return the
  address those fields fix and the owner and guardian keys they name, so
  recovery flows can tell "not discoverable from a phrase" apart from "no such
  account" and still verify an account by checking both. WASM:
  `inspectAccountDeployment()`.
- Add the guardian form of the Argent constructor:
  `ArgentConstructorLayout::constructor_calldata_with_guardian`,
  `ArgentAccount::calculate_address_with_guardian` and
  `ArgentCairo0::constructor_calldata_with_guardian` (`[owner, guardian]` for
  v0.3.x, `[0, owner, 0, 0, guardian]` for v0.4.0+). A guardian is
  per-account and not in the seed, so discovery cannot enumerate these
  addresses; once an address is known, the guardian in that account's
  `DEPLOY_ACCOUNT` calldata reproduces it exactly. It must come from that
  transaction: a guardian can have been changed or removed since deployment,
  and the current one then reproduces nothing. A zero guardian means no
  guardian and gives the guardian-less address. WASM:
  `deriveArgentAccountAddressWithGuardian()`.

### Changed

- WASM `getAccountClassHashes()` keeps its shape and existing keys but adds the
  Braavos entries `base-1.0.0`, `account-1.1.0` and `account-1.2.0` and
  Argent `0.5.0`. The `argent_legacy` labels now follow Argent X's constants
  (`0.2.4`, `0.2.3`, `0.2.2`, `0.2.1`); the former `0.2.0` key, which held the
  proxy hash a second time, is removed. The export is superseded by
  `getAccountClassRegistry()`.
- `generate_candidates` returns 16 candidates per index (was 11). The first
  candidate of each wallet type is the address earlier releases returned: the
  default Argent preset and the current Braavos base lead their groups.
  OpenZeppelin candidates now come from the class registry (the embedded
  manifest) rather than a separate constant. Braavos candidates carry
  `class_version` `"base v1.1.0"` / `"base v1.0.0"` (was `"base"`).
- The gateway/oracle Braavos allowlist holds the base (deployment) classes
  only; `BraavosAccount::LEGACY_CLASS_HASH` is an implementation class and is
  no longer accepted for derive/deploy.

### Fixed

- Reduce `calculate_contract_address` results modulo `2^251 - 256`, matching
  the sequencer, starknet.js, and Cairo's deploy-syscall address helper. The
  WASM and C-ABI wrappers inherit the fix. Addresses below the bound, which is
  every address seen in practice, are unchanged.
- `ArgentConstructorLayout::decode` validates each `Signer` variant's payload
  and the trailing guardian option, instead of classifying an owner from its
  variant tag alone. Truncated or over-long calldata (`[1]`, a half-written
  `u256`, trailing felts) is now rejected as malformed rather than reported as
  a non-Starknet owner, which is what the documented contract always claimed.
  Values are range-checked against the types the constructor deserialises, so
  a `u256` limb wider than `u128`, an `EthAddress` over 160 bits, an origin
  byte over `0xff`, or a zero where Cairo requires `NonZero`, is malformed
  too.
- `inspect_deployment` rejects an owner that is not a Stark-curve
  x-coordinate, on every path that reports one: a guardian, an unknown proxy
  target, or a plain deployment. Such a felt is no key's public key, so a
  constructor naming it describes a deployment no seed reproduces, even where
  the salt matches it trivially. Zero is one such felt. The predicate is
  published as `is_stark_public_key`.
- Guidance for verifying a guarded Argent account now points at the account's
  `DEPLOY_ACCOUNT` calldata for the guardian. An account's current guardian
  can have been changed or removed since deployment, and only the deploy-time
  guardian reproduces the address.

### Security

- The WASM `deriveBraavosAccountAddress` and the gateway/oracle Braavos paths
  no longer derive from an implementation class hash or an unrecognised class
  hash. Braavos accounts upgrade inside their deploy transaction, so the class
  an account runs (what `starknet_getClassHashAt` returns) never fixed its
  address: deriving from it produced a plausible address no deployment can
  ever occupy. Both now return an invalid-class-hash error naming the base
  classes to use. `allow_unlisted_class_hash=true` still admits an unknown
  hash but cannot admit a known implementation class.

## [0.11.0] - 2026-09-02

### Added

- Add `ArgentAccount::try_with_class_hash`, which rejects a class hash with no
  known constructor layout instead of guessing one, and
  `ArgentAccount::known_classes`, the single table of known Argent classes
  (class hash, version label, constructor layout) that `known_class_hashes` and
  `layout_for_class_hash` now derive from. `ArgentAccount::new`,
  `with_class_hash_and_layout` and `layout_for_class_hash` keep their
  signatures.
- Add the `argent_address` example (`MNEMONIC=... cargo run -p krusty-kms
  --example argent_address`), which prints the derived Argent address for every
  known class version and both key schemes, for comparison against a real
  wallet.

- Add `krusty_kms_common::fee::ResourceBoundsCeiling`, a validated per-dimension
  ceiling on V3 resource bounds, together with `Wallet::with_fee_ceiling`,
  `deploy_oz_account_with_fee_ceiling`, and
  `StarknetGatewayBackend::with_deploy_fee_ceiling` to apply it. Existing APIs
  are unchanged and stay RPC-estimated when no ceiling is supplied.

### Security

- An Argent class hash that this crate does not recognise is no longer assumed
  to use the v0.4.0 constructor layout. Argent changed its constructor once
  already (v0.3.x to v0.4.0), so an unrecognised class may or may not accept
  that calldata — and the class hash alone cannot say which. Where it does not,
  the constructor cannot deserialise its calldata: the address is permanently
  undeployable and funds sent to it are stranded (see the 0.10.0 Argent
  calldata fix). Deriving on an unverified guess is what is refused. The WASM
  `deriveArgentAccountAddress` and the gateway/oracle Argent paths now return an
  invalid-class-hash error for an unrecognised class hash. This applies to the
  gateway even when `allow_unlisted_class_hash=true`: the override can waive the
  allowlist but cannot supply a constructor layout. Callers deriving for a class
  this crate does not know must state the layout with
  `ArgentAccount::with_class_hash_and_layout`; the gateway/oracle and WASM
  surfaces have no layout field, so a genuinely new Argent class needs a krusty
  release to become derivable there. `ArgentAccount::with_class_hash` keeps its
  old guessing behaviour and is deprecated.
- Gateway deploy and derive flows no longer hold a starknet-rs `SigningKey`
  (a plain, non-zeroizing `Felt` copy of the private key) across the deploy
  acceptance wait. Public-key derivation and descriptor validation use the
  kms-native `stark_public_key` path; the signer and account factory are
  confined to the transaction submission and dropped before any polling
  begins. Zero or out-of-range private keys now return an error instead of
  panicking inside the curve arithmetic.
- Provider transport failures no longer echo the RPC endpoint URL. starknet-rs
  forwards `reqwest::Error`'s `Display`, which includes the full request URL
  (path and query commonly carry the provider API key), into
  `ProviderError::Other`; the gateway stored that text in the operation log
  and returned it to oracle callers, and the client surfaced it in
  `KmsError::RpcError`. Transport errors now map to a fixed
  `provider transport error: <kind>` (`timeout`, `connect`, `status <code>`,
  `decode`, `json-rpc code <n>`, `other`); typed Starknet JSON-RPC errors keep
  their message. Cleartext-URL rejection messages in `create_provider` show
  only `scheme://host[:port]`. Adds `krusty_kms_common::error::redact_url` and
  `REDACTED_URL_PLACEHOLDER` for the same purpose in downstream code.
- When a fee ceiling is supplied, RPC fee estimates are admitted against it
  before signing and the admitted bounds are pinned on the transaction, so an
  inflated estimate from an untrusted RPC can no longer widen the signed fee
  authorisation. Estimates above the ceiling are rejected, never clamped.
- Multisig contract reads and Tongo event pagination route provider failures
  through the same redacting classifier as the wallet paths.
- Reject `u128` overflow when computing the post-fund audited balance instead
  of wrapping, and keep `overflow-checks` on in release builds of
  `krusty-kms-common`, `krusty-kms-crypto`, and `krusty-kms-sdk`. The profile
  override applies to builds driven from this workspace; downstream consumers'
  own profiles govern their builds (L-1).
- Enable the `bip39/zeroize` feature and wipe parsed mnemonics, generation
  entropy, and the C-ABI phrase copy on drop (L-12).
- Cap discovery scans at `krusty_kms::discovery::MAX_DISCOVERY_INDEX` (1024
  indices) with checked capacity arithmetic; larger `max_index` values return
  `InvalidDerivationPath` instead of running unbounded PBKDF2 work or
  overflowing (L-8).
- Bound `Tx::wait` polling: intervals below `MIN_WAIT_INTERVAL_SECS` are raised
  to it, timeouts above `MAX_WAIT_TIMEOUT_SECS` are capped, and the deadline
  uses checked arithmetic so `u64::MAX` no longer panics. `WaitOptions::new`
  validates the same bounds (L-9).
- Make the gateway `SystemClock` non-decreasing: readings advance along a
  monotonic timeline that re-anchors to the wall clock only when the wall clock
  is ahead (forward step, resume from suspend) and ignores backwards steps, so
  clock corrections can neither revive expired snapshot-cache entries and
  tracked operations nor freeze their ageing (L-7).
- `cargo-deny` now rejects duplicate dependency versions. Every remaining
  duplicate is an individually justified `skip` in `deny.toml` naming the
  third-party path that forces it (see `docs/supply-chain.md`), so a new
  second copy of a crypto or parsing crate fails CI instead of warning.

### Changed

- Sign and verify Stark ECDSA with `starknet-rust-crypto` 0.19.1, the version the
  `starknet-rust` 0.19.1 stack already links, instead of a second 0.9.0 copy. The
  public API and the signing test vectors are unchanged; the duplicate
  `starknet-rust-crypto`, `starknet-rust-curve`, and `crypto-bigint` 0.5 builds
  leave the lockfile.

## [0.10.0] - 2026-09-02

### Added

- Add mnemonic-bound NIP-44 and NIP-59 application envelopes to the Rust and
  WASM APIs, including strict event, recipient, identifier, entropy, and
  nested-payload validation.

### Security

- Fix Argent account constructor calldata. The v0.4.0 layout now encodes the
  absent guardian as the Cairo `Option::None` tag (`[0, owner, 1]`), and the
  v0.3.0 / v0.3.1 class hashes use their `(owner, guardian)` felt layout
  (`[owner, 0]`). Previously every Argent address computed by `krusty-kms`
  (`ArgentAccount`), the gateway, account discovery, and the WASM
  `deriveArgentAccountAddress` export used `[0, owner, 0]`, which no Argent
  class can deserialise, so nothing could ever be deployed at those addresses.
  **Do not fund Argent addresses derived with any earlier krusty-kms release
  (0.7.0 and below on crates.io)**; re-derive them with this release before
  use. Funds already sent to such an address cannot be recovered through
  account deployment. The fix is verified
  against a deployed Argent v0.4.0 account
  (`crates/kms/tests/discovery_test`). `ArgentAccount::with_class_hash` now
  selects the layout from known class hashes; `ArgentConstructorLayout` and
  `ArgentAccount::with_class_hash_and_layout` make it explicit.
- Bound Starknet RPC and multisig coordinator connect/read/request deadlines,
  cap coordinator bodies before JSON parsing, and bound event pagination by
  wall time, pages, events, serialized bytes, and continuation-token size. RPC
  redirects and ambient proxies are disabled so request bodies remain on the
  configured origin.
- Use the canonical SNIP-12 encoder for typed-data hashing. Previously accepted
  noncanonical documents can now produce a different hash or fail closed, and
  signatures created over those old hashes must not be treated as canonical
  SNIP-12 signatures.

### Changed

- Use the non-yanked `chacha20` 0.10.2 release for NIP-44 encryption.
- C-ABI `KmsFelt` / `KmsProjectivePoint` decode sites bail with `let ... else`
  rather than a match arm, and the decoders report failure as a typed
  `InvalidInput` widened to `KMS_ERR_INVALID_INPUT` once at the boundary. No
  ABI, status-code, or behaviour change; it clears a critical
  `rust/hard-coded-cryptographic-value` alert in which an error-code constant
  returned from a match arm appeared to reach a `salt` argument.

## [0.7.0] - 2026-08-16

### Security

- Reject cleartext `http://localhost` RPC URLs unless every resolved address
  is loopback, and pin the HTTP client to that full RRset so later DNS
  lookups cannot rebind to metadata or RFC1918. `krusty-kms-client` now
  uses reqwest 0.13 so the pin uses the same client type as `HttpTransport`.

### Added

- Add chain- and pool-scoped STRK20 viewing-key derivation stages for hardware
  signers. Signature folding verifies the expected public key and message, and
  preserves the original unscoped Rust and WASM APIs for compatibility.

### Fixed

- Reject non-canonical field encodings in every C-ABI `KmsFelt` struct decoder
  instead of silently reducing them, including projective identity coordinates.

## [0.6.0] - 2026-08-11

This release consolidates every change merged after `0.5.4`. The previously prepared
`0.6.0` through `0.9.7` version candidates were never tagged or published.

### SDK proof operations

- Split the Tongo SDK proof operations and their tests into focused per-operation
  modules while preserving the existing public API.

### Dependency compatibility

- Adapt scrypt KDF call sites to `scrypt` 0.12 `Params::new` (log_n, r, p).

- Bump `starknet-rust` to 0.19.1 across wallet-api/client/gateway (and controller)
  and adapt call sites for Result-returning curve helpers.
- Raise workspace `starknet-types-core` minimum to 0.2.4.

- Coordinate `aes` 0.9 + `ctr` 0.10 (shared `cipher` 0.5) for Web3 secret
  storage keystore decryption.

- Migrate to `rand`/`rand_core` 0.10 (`TryRng`/`SysRng` renames) and
  `getrandom` 0.4 for SysRng/wasm_js compatibility. Krusty public helpers
  (`random_felt`, `fill_random_bytes`, WASM `randomFelt`/`randomBytesHex`)
  keep the same signatures; fallible helpers still surface `getrandom::Error`
  (now from getrandom 0.4).

- Migrate scalar modular arithmetic to `crypto-bigint` 0.7 `ConstMontyForm`
  (replacing the removed `Residue` API).

### Maintainability and public API hygiene

#### Added

- Maintainability guardrails: CI fitness checks for file-size ratchet, dependency
  DAG, `unsafe` policy, secret hygiene, FFI/WASM surface freezes, design-note
  gates, `cargo-deny`, rustdoc link checks, and locked `cargo-semver-checks`
  (see `docs/maintainability-guardrails.md`).

#### Fixed

- Align `TongoKeyPair` `Debug` with `NostrKeyPair` by redacting as `"***"`.
- Broken rustdoc intra-doc links in `SecretFelt`, range helpers, and OZ deploy
  docs.
- Set `license` metadata on `krusty-kms-cabi`.

#### Changed

- Keep `starknet-types-core` on a caret requirement (`"0.2.0"`) and rely on
  `Cargo.lock` + locked rustdoc JSON for semver checks (exact pins would break
  downstream resolution).

### Security hardening

Third security-hardening pass, covering the Medium and Low/Info findings
backlog from the full-repository audit (#46). Critical/High passes landed in
#41 and #45.

#### Changed

- **Breaking:** `SecretFelt::expose_secret_hex` now returns
  `Zeroizing<String>` instead of `String`, so exported key hex is scrubbed on
  drop (M-07). Callers that need an owned `String` must copy explicitly via
  `.as_str().to_owned()`.
- **Breaking:** `KmsError::InsufficientBalance` is now a fieldless variant.
  It previously carried `{ available, required }`, which leaked the exact
  confidential plaintext balance into JS/FFI error strings and logs (M-03).
  The same change applies to the wasm and gateway error mappings.
- **Breaking:** account-discovery secret accessors are now fallible.
  `CandidateAccount::{expose_private_key, with_secrets}` and
  `DerivedKeypair::{expose_private_key, with_secrets}` return `Result`, so a
  value deserialized from the public-only JSON form reports a missing key
  instead of yielding an empty string that could flow into signing or export
  paths (M-05). Both types now zeroize their private key on drop and expose
  `verify_key_binding()` to re-verify that the private key derives the stated
  public key after a serialization round-trip.
- **Breaking:** OpenZeppelin account discovery emits two candidates per
  derivation index — `salt = public_key` (matching the deploy/gateway
  default) plus the legacy `salt = 0` — so recovery no longer misses accounts
  deployed by this project's own flow (M-06). Callers that assumed a fixed
  candidate count per index must adjust.
- **Breaking:** the wasm `generateAccountAddresses` compact view now maps each
  wallet type to an **array** of every candidate address for that type, rather
  than a single address string:
  `{ "0": { "OpenZeppelin": ["0x…", "0x…"], … } }`. It previously kept only
  the first address per wallet type, which silently hid deployed accounts in a
  recovery path — three Argent legacy class hashes and four Argent Cairo 0
  proxy implementations were being discarded, and adding the OpenZeppelin
  `salt = public_key` variant above would have displaced the legacy
  `salt = 0` address this API used to return.
- **Breaking:** `WaitForAcceptance` policies are bounded more tightly:
  `timeout_ms` is capped at 15 minutes (was 24 hours) and `poll_interval_ms`
  must be at least 250 ms. Transports serve requests sequentially, so an
  unbounded wait monopolized the pipe and a tiny interval flooded the RPC
  endpoint (M-10). Use `SubmitOnly` plus `GetOperationStatus` polling to
  track slower deployments.
- **Breaking:** `krusty-kms-crypto`'s `test-utils` feature is renamed to
  `insecure-deterministic-rng`, and enabling it is no longer sufficient to
  activate the deterministic stream: `set_deterministic_rng` now also
  requires `KRUSTY_KMS_ALLOW_DETERMINISTIC_RNG=1` in the process
  environment, so a dependent crate turning the feature on through cargo
  feature unification cannot silently disable real entropy (M-20).
- Scalar arithmetic modulo the curve order is now constant-time, backed by
  `crypto-bigint` Montgomery residues instead of variable-time `num-bigint`.
  Proof responses derived from secret scalars (`s = r + c*x`) no longer leak
  key material through timing on shared hosts (M-02). Transcripts are
  unchanged — all checked-in prover and cross-language parity vectors still
  pass.
- Snapshot cache metadata leaving the gateway is quantized to a 5-second
  grid. The cache is shared across all callers, so exact timestamps on a
  `Hit` revealed when another caller last queried the same address (M-12).
  Internal freshness and TTL decisions still use exact values, and the cache
  entry retains the exact generation time so TTL deadlines are unaffected.

  `age_ms` is **not** the quantized true age. Quantizing the true age leaves
  the oracle intact, because the bucket *transition* is itself the signal: a
  caller polling a shared entry sees age flip at the instant `now` crosses
  `generated_at + 5s`, and knowing its own clock it can pin `generated_at` to
  its polling resolution. Both exposed fields are instead derived from
  independently quantized buckets —
  `generated = floor(generated_at / 5s)` and `age = ceil(now / 5s) - generated`
  — so every term is already known to the caller (its own clock, plus the
  `generated` bucket in the same response), `age_ms` conveys no additional
  information, and its transitions occur on absolute wall-clock boundaries
  simultaneously for every entry. Rounding `now` up keeps the reported age
  conservative: it may over-state age by up to one quantum but never
  under-states it, so a consumer cannot conclude an entry is fresher than it
  is.
- Snapshot requests are limited to 16 tracked tokens, since each token costs
  backend RPC calls (M-11).
- Only `https://` RPC endpoints are accepted by `create_provider`, with a
  loopback-only exception (`localhost`, `127.0.0.1`, `::1`) for local
  devnets (M-14).

#### Fixed

- Gateway `sign` verifies the request's `chain_id` against the configured
  backend before recording it in the signed provenance, so the attested
  chain is a verified fact rather than a caller claim (M-09).
- JNI string arguments are converted through an explicit UTF-16 → standard
  UTF-8 path instead of `GetStringUTFChars`' modified UTF-8 (CESU-8).
  Passphrases containing non-BMP characters now derive the same keys on the
  JVM as on Swift, Dart, and Rust; previously they diverged, making funds
  unreachable from one platform (M-22). Unpaired surrogates are rejected,
  and every extracted string buffer is securely wiped.
- `kms_felt_from_hex` and `kms_felt_from_bytes_be` reject non-canonical
  inputs (>= the field prime) instead of silently reducing them, which could
  turn a 32-byte key into a *different* key while the JSON paths rejected
  the same input (M-25).
- The FFI account registry recovers from mutex poisoning instead of failing
  every subsequent call for the process lifetime after one panic (M-23).
- Malformed SNIP-12 enum type strings (for example `"a)b("`) from
  dapp-supplied typed data return an error instead of panicking on an
  out-of-bounds slice (M-08).
- RPC felts are converted to `u128`/`u32` with explicit range checks.
  `get_rate` feeds `approve(amount * rate)`, where a silently truncated
  value would inflate the granted allowance (M-13).
- Plaintext key buffers are zeroized in `encrypt_private_key` and both
  intermediate copies inside `EthSigner::from_hex` (M-07).
- `decryptBalance`'s `max_search` is capped at 2^20 and `randomBytesHex`'s
  length at 1024 bytes, so JS callers cannot pin the calling thread or force
  an unbounded allocation (M-16). The cap is deliberately close to the
  existing default: the search is a linear scan costing a curve addition plus
  an affine conversion per step (~420k steps/sec natively in release, slower
  under wasm), so a nominally-finite ceiling like 2^32 would still occupy the
  calling thread for hours and provide no protection. Recovering larger
  balances needs a better algorithm, not a larger linear bound.
- `FeltHex::parse` rejects values that alias to a different field element,
  including exactly the field prime, which upstream `Felt::from_hex` accepts
  and maps to 0.
- BIP-44 derivation rejects `index`, `account_index`, and `coin_type` values
  with the BIP-32 hardened bit set. Path builders OR that bit in, so such a
  value silently aliased to another caller's key.
- `isValidStarkPrivateKey` now requires `0 < key < n`. Keys in `[n, p)`
  previously validated but silently reduce mod the curve order when signing,
  i.e. they alias to a different key.
- `Amount::to_human` no longer panics for `decimals >= 39`, where
  `10^decimals` overflows `u128`.

#### Security / supply chain

- The workspace-root `cargo-audit` ignore list is now empty; the ignores
  motivated by the workspace-excluded `krusty-kms-controller` crate moved to
  `crates/controller/.cargo/audit.toml`. Carrying them at the root masked
  the same advisories if a production dependency ever regressed onto an
  affected version (M-17).
- `account_sdk` is pinned by immutable commit rev rather than a mutable git
  tag (M-18).
- Verified and documented the publisher provenance of the `starknet-rust`
  crate family in `docs/supply-chain.md` (M-19).
- Both publish workflows now run fmt, clippy, the full test suite, and
  `cargo audit` as a gating job before publishing, and `npm publish` passes
  `--provenance` (M-21).
- Removed an orphaned, uncompiled, unaudited `wallet/eth.rs` (661 lines),
  configured Dependabot across all package ecosystems, and added
  keystore/key-material patterns to `.gitignore`.

### Internal refactoring

#### Changed

- Internal refactor only: split the gateway `backend.rs` module into focused
  submodules (backend interface, Starknet JSON-RPC implementation, acceptance
  polling, deploy error mapping, RPC helpers). Follow-up to #51/#55; no public
  API or behavior changes.

### Multisig coordination

#### Changed

- **Breaking:** multisig coordination notices are now cryptographically
  authenticated (#52). `MultisigCoordinator::publish`/`messages`/`subscribe`
  exchange a versioned `MultisigCoordinationEnvelope` (signed schema v1, or
  the legacy unsigned message as v0). New
  `SignedMultisigCoordinationMessage` carries the claimed actor's account
  signature over a domain-separated hash of
  `(topic, message_kind, payload_hash)`; receivers authenticate it against
  the on-chain signer set and the actor's account contract (SNIP-6
  `is_valid_signature`) via `Multisig::verify_signed_message`, or offline via
  `verify_with_stark_public_key`. Forged confirmation/revocation/execution
  notices and proposer/memo attribution tampering by a compromised
  coordinator no longer verify. Every verification entry point recomputes a
  proposal's `transaction_id` before considering the signature, since the
  signing hash covers `calls`/`salt` only transitively through that id.
  `verify_signed_message` pins its signer-set
  and signature reads to a single block hash, and envelope deserialization
  rejects any payload that carries `version` but is not a well-formed signed
  envelope, so authentication cannot be silently stripped. Verified notices
  prove actor authorization only — not publisher identity, freshness, or
  uniqueness — so consumers that tally them must deduplicate by
  `(actor, topic, message kind)`.

### Dependency surface

#### Changed

- **Breaking:** NATS multisig coordination is now opt-in through the
  `krusty-kms-client/nats` feature, removing its dependency subtree from the
  default client graph.
- Deduplicated Starknet signing onto Software Mansion's
  `starknet-rust-crypto` package and removed unused direct, test-only, and WASM
  dependencies across the workspace.
- Removed the archived `console_error_panic_hook` from the WASM packages.

### Internal refactoring (continued)

#### Changed

- Internal refactor only: split oversized source files into focused modules
  (`gateway` runtime, `client` multisig, `domain`, `oracle`, `wasm`
  account/signing, `kms` discovery, `crypto` ElGamal tests) per the PR #45
  review follow-up (#51). No public API or behavior changes; all crate-root
  paths are preserved via re-exports.

### Core security and account APIs

#### Changed

- **Breaking:** `stark_public_key` now returns `Result` and rejects zero or
  out-of-range Stark private keys via `validate_stark_private_key` (H-08),
  propagated through the WASM exports.
- **Breaking:** `Multisig::new` takes the expected `ChainId`, and
  `MultisigProposal` carries a `chain_id`; `confirm_proposal` rejects
  proposals and wallets bound to any other chain before signing (H-02
  follow-up).
- ElGamal: new `encrypt_strong`/`verify_strong` whose Fiat-Shamir challenge
  `H(prefix, pk, L, R, AL, AR)` additionally binds the public key and the `AR`
  commitment (H-01); legacy `encrypt`/`verify` retained for deployed
  verifiers. New `kms_elgamal_encrypt_strong` C ABI export, published in the
  C, JVM, Swift, and Dart bindings.
- Gateway operation IDs are random 128-bit hex instead of sequential (H-06),
  and OS-entropy failures now return a retryable `Internal` error instead of
  panicking.

#### Fixed

- Gateway wait loops: deadline arithmetic no longer overflows, per-poll sleeps
  are capped at the remaining deadline, and `timeout_ms`/`poll_interval_ms`
  are bounded by `MAX_WAIT_TIMEOUT_MS` (H-04).
- Snapshot cache policies clamp caller-provided `ttl_ms` and
  `stale_while_revalidate_ms` to server-side maximums (H-05).
- Multisig coordination: receive-side validation of coordinator messages
  (topic consistency, proposal transaction-id integrity) in the NATS and HTTP
  coordinators (H-02).
- FFI/JNI/Swift secret hygiene: `Zeroizing`/`SecretFelt` wrap mnemonics,
  seeds, derived keys, and ElGamal scalars across the FFI surface (H-11);
  binding-side copies are wiped with `memset_s`/`explicit_bzero` (H-12);
  Swift `ethSign` rejects non-32-byte keys (H-09); JNI array conversions
  validate null/length and guard allocation-size overflow (H-13).
- Trust-model documentation for `SecretResolver`, `SecretRef`, and
  `StdioOracle` (C-01).

## [0.5.4] - 2026-08-10

### Changed

- crates.io publishing now uses GitHub Actions OIDC trusted publishing.
