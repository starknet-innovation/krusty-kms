# @starknetfoundation/krusty-kms-wasm

Browser-focused WebAssembly bindings for Krusty KMS account, signing, hashing,
and Starknet utilities.

## Install

```sh
npm install @starknetfoundation/krusty-kms-wasm
```

## Use

Initialize the module before calling its exports:

```ts
import init, {
  getVersion,
  poseidonHash,
} from "@starknetfoundation/krusty-kms-wasm";

await init();

console.log(getVersion());
console.log(poseidonHash("0x1", "0x2"));
```

## Felt inputs

Felt arguments accept decimal digit strings (`"1000"` means one thousand) or
`0x`/`0X`-prefixed hexadecimal strings (`"0x1000"` means 4096). This applies
to felt values in `compileCalls`, transaction hashes, account addresses,
signing, hashing, point coordinates, and proof inputs. Unprefixed hexadecimal
text such as `"abcd"`, whitespace, and values outside the Stark field are
rejected. `encodeFelt` also accepts booleans and surrounding whitespace.
Byte strings and Nostr identifiers have their own documented formats.

**Behavior change:** Earlier versions silently read unprefixed digit strings
as hexadecimal in most exports. Callers that intended hexadecimal must add
`0x`; callers that intended decimal can keep their digit strings.

Run `init()` once and share its promise. Once `init()` has resolved, calling
it again returns the same instance, but two calls that overlap (the second
starting while the first is still loading) each instantiate the module. The
one that finishes last replaces the instance under every object created on
the other: their getters fail with `RuntimeError: Out of bounds memory
access`, and their frees can release objects the new instance has since
created.

```ts
// krusty.ts: the one place that initializes the module
import init from "@starknetfoundation/krusty-kms-wasm";

export const krustyReady = init();
```

`signNostrMessage(privateKey, messageHex)` signs the decoded message bytes
directly with deterministic BIP-340 (`aux_rand = 0`); it does not hash the
message first. For Nostr events, compute the canonical 32-byte event id and
pass it to `signNostrEventId`.

## Secrets

Pass primitive strings for mnemonics, passphrases, passwords, private keys,
seeds, symmetric keys and plaintext. The bindings check their types and
decode them into buffers that are wiped on return. Invalid UTF-16 is
rejected. A keypair retains its private key until replacement or disposal.
Call `free()` as soon as you finish using it.

JavaScript strings cannot be reliably erased. Keep inputs and returned
keys, mnemonics, plaintexts and viewing keys out of logs and persistent
storage. Prefer public-only derivation when possible.

## JavaScript inputs

Pass plain objects with own properties and dense arrays. For V3 transaction
resource bounds, use either snake case or camel case for each field. Supply
amounts and prices as strings. An omitted, `null` or `undefined` data gas
bound defaults to zero. Unreadable fields or duplicate spellings are errors.

Ship the generated JavaScript and WebAssembly binary together from one build.
Use the JavaScript exports in the package for stable application interfaces.

This package is generated with `wasm-pack --target web` and is intended for
browser-oriented ESM toolchains that support loading WebAssembly modules.

This package takes the Krusty workspace version and is supported for
production use on the stable 4.x line. Its JavaScript API follows semantic
versioning: breaking export or deterministic key/address behavior changes
require a new major version. Security fixes go to the latest 4.x release; see
the [security policy](https://github.com/starknet-innovation/krusty-kms/blob/main/SECURITY.md)
for how to report a vulnerability.

Before upgrading from 3.x, read the
[4.0 migration guide](https://github.com/starknet-innovation/krusty-kms/blob/main/docs/migration-4.0.md).
Key derivation is unchanged. `encryptPrivateKey` rejects scrypt N above 2^18
with a `CRYPTO_ERROR`; `decryptPrivateKey` rejects it with a
`SERIALIZATION_ERROR` (use `decryptPrivateKeyHighCost` to recover older keys)
and throws `Error` objects with a `code` instead of bare strings. Scrypt-N
arguments must be numbers rather than numeric strings, and auditor-enabled
Tongo proofs emit the Tongo 1.3.2 audit hint format.

Before upgrading from 2.0.0, read the
[3.0 migration guide](https://github.com/starknet-innovation/krusty-kms/blob/main/docs/migration-3.0.md).
`deriveArgentLegacyKeypair`, `deriveArgentLegacyPublicKey` and ArgentLegacy
discovery change keys for inputs whose intermediate Ethereum key has leading
zero bytes. Preserve the 2.0.0 recovery path for affected existing accounts;
upgrading does not move their funds or change their owner.

## License

MIT OR Apache-2.0
