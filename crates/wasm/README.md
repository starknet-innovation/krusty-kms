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

Exports that take a secret (mnemonic, passphrase, password, private key,
seed, symmetric key, plaintext) wipe their WASM copy of it when the call
returns. They cannot wipe your JavaScript string, and a non-ASCII string can
leave a partial copy in freed WASM memory. Secrets an export returns (derived
or decrypted keys, mnemonics, plaintexts, viewing keys) are plain JavaScript
strings: keep them out of logs and persistent storage.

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

## Starknet L1 development network

Use the [wallet guide](https://github.com/starknet-innovation/krusty-kms/blob/main/docs/l1-wallets.md)
for the pinned public revision, JSON schema and account policy checks. These
functions take `0x`-prefixed lowercase hex for byte strings. The mnemonic and
passphrase each accept at most 4,096 UTF-8 bytes. Keep signing off the UI
thread. JavaScript strings and runtime copies may remain in memory.

```ts
import {
  l1PublicKey, l1Address, l1DeclaredAddress, l1EncodeBody, l1TransactionHash,
  authorizeL1Transaction, verifyL1Authorization, l1EncodeTransaction,
} from "@starknetfoundation/krusty-kms-wasm";

// After init(), for an approved owner-only action and a trusted wallet profile.
const key = l1PublicKey(mnemonic, passphrase, tag, index);
const keyHash = l1Address(tag, key);
if (profile.network !== approvedAction.network || profile.sender !== approvedAction.sender ||
    profile.tag !== tag || profile.threshold !== 1 || !profile.keyHashes.includes(keyHash) ||
    approvedAction.signer_set !== "owner") throw new Error("Check account policy");
if (approvedAction.declaration &&
    l1DeclaredAddress(JSON.stringify(approvedAction.declaration)) !== profile.sender) {
  throw new Error("Wrong declaration");
}
const body = l1EncodeBody(JSON.stringify(approvedAction));
const hash = l1TransactionHash(body);
const auth = authorizeL1Transaction(mnemonic, passphrase, tag, index, hash);
if (!verifyL1Authorization(auth, hash)) throw new Error("Invalid signature");
const transaction = l1EncodeTransaction(body, auth, null);
```

Use plain JSON data for the reviewed action. Include a declaration only
on first use of a declared account. Always
compare the sender, network and signer keys against trusted state. An account
retains its address across key rotations. Verification proves only that the
key inside the authorization signed the hash. Treat any thrown error as a
failure. See the guide for co-signing and recovery.
