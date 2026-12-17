<p align="center">
  <img src="assets/krusty-crab.png" width="400" alt="Krusty" />
</p>

<h1 align="center">Krusty</h1>

<p align="center">
  Deterministic key management, Starknet account tooling, and protocol cryptography in Rust.
</p>

> **Status**: Krusty is on the stable 4.x line and the published crates and the npm package listed below are supported for production use. Their public API follows semantic versioning: breaking changes wait for a new major version. The internal crates and the experimental gaming crates are not covered by this commitment. See [SECURITY.md](SECURITY.md) for supported versions and how to report a vulnerability.

Krusty provides BIP-39/44 key derivation for Starknet and Nostr domains, deterministic Stark and Nostr signing, OpenZeppelin account descriptor/address calculation, Tongo confidential proof generation, and a focused Starknet client/gateway surface.

For the experimental Starknet L1 devnet, see the [wallet guide](docs/l1-wallets.md)
for addresses, configuration, signing, browser and mobile APIs, and a live
local test. The [signing benchmarks](docs/l1-benchmarks.md) compare all four
schemes. The public protocol is still changing. Use public test inputs only.

PQB vault key-management primitives are available in `krusty_kms::pqb`; see
[the integration guide](docs/pqb-kms.md) for the disclosure and journal boundary.

For upgrades from 3.x, read the [4.0 migration guide](docs/migration-4.0.md):
key derivation is unchanged, but key encryption limits, Tongo audit hints and the
NATS coordinator's `async-nats` version change. For upgrades from 2.0.0, read the
[3.0 migration guide](docs/migration-3.0.md) first: Argent legacy derivation
changes keys for affected inputs with leading zero bytes.

## Published Crates

Maintainers should follow the [crates.io release playbook](docs/crates-release.md).

```
krusty-kms-common     Shared value types, errors, and exact serialization helpers
krusty-kms-wallet-api Shared wallet execution contract: transaction tracking, wait options,
                      and the minimal WalletExecutor boundary shared by wallet crates
krusty-kms-domain     Pure typed integration contracts for gateway/client orchestration
krusty-kms-gateway    Long-lived runtime for derive/check/deploy/sign/query flows with
                      explicit secret, cache, and RPC boundaries
krusty-kms-crypto     Cryptographic primitives and zero-knowledge proofs
krusty-kms            Deterministic derivation, account descriptors, and Stark/Nostr signing
krusty-kms-sdk        Tongo protocol operations: fund, transfer, withdraw, rollover,
                      ragequit for confidential balances
krusty-kms-client     Focused Starknet wallet, deployment, Tongo account, and call-builder client
```

## Published npm Package

```
@starknetfoundation/krusty-kms-wasm  WebAssembly bindings for browser environments
                                     (built from crates/wasm, takes the workspace version)
```

## Internal Crates

These remain in the repository for internal, experimental, or integration-specific use:

```
krusty-kms-oracle     Versioned stdio transport on top of the gateway
krusty-kms-controller Cartridge Controller integration
krusty-kms-cabi       C ABI shared library (libkms)
mental-poker*         Experimental gaming protocol crates
qb-game               Experimental game crate
```

## Language Bindings

| Package | Language | Method |
|---------|----------|--------|
| `packages/kms-swift` | Swift | SwiftPM via C FFI |
| `packages/kms-jvm` | Java/Kotlin | JNI |
| `packages/kms-dart` | Dart | dart:ffi |
| `packages/kms-c` | C | Header distribution |
| `@starknetfoundation/krusty-kms-wasm` | JavaScript/TypeScript | npm / wasm-pack |

## Quick Start

```bash
bash tools/check.sh quick  # Formatting and fast maintainability checks
bash tools/check.sh rust   # CI-equivalent native Rust lint/examples/tests
bash tools/check.sh wasm   # JS/WASM boundary tests under Node
bash tools/check.sh all    # Standard pre-handoff check
```

Use `bash tools/check.sh help` for granular modes. Native workspace tests exclude
`krusty-kms-wasm`; its boundary is exercised separately through `wasm-pack`.

## Examples

Examples live in:

```text
crates/kms/examples/key_derivation.rs
crates/kms/examples/stark_sign.rs
crates/kms/examples/nostr_sign.rs
crates/kms/examples/oz_address.rs
crates/kms/examples/oz_multisig_address.rs
crates/client/examples/oz_multisig_coordination.rs
crates/sdk/examples/tongo_proof_generation.rs
```

OpenZeppelin multisig wallet integration, devnet tests, and the CLI-style
transaction lifecycle are documented in
[`docs/oz-multisig-wallet-guide.md`](docs/oz-multisig-wallet-guide.md).
Architecture, trust boundaries, upgrade assumptions, and transaction-ordering
limits are documented in
[`docs/architecture-and-trust-boundaries.md`](docs/architecture-and-trust-boundaries.md).

### WASM

```bash
cd crates/wasm && wasm-pack build --target web
```

### JavaScript / TypeScript

Install the published browser-oriented ESM package:

```bash
npm install @starknetfoundation/krusty-kms-wasm
```

Initialize it before calling its exports:

```ts
import init, {
  getVersion,
  poseidonHash,
} from "@starknetfoundation/krusty-kms-wasm";

await init();

console.log(getVersion());
console.log(poseidonHash("0x1", "0x2"));
```

See the [npm package](https://www.npmjs.com/package/@starknetfoundation/krusty-kms-wasm)
for the generated API documentation.

`computeInvokeTransactionHashV3` accepts an optional final `proofFacts`
argument for proof-carrying invoke-v3 transactions:

```ts
const txHash = computeInvokeTransactionHashV3(
  senderAddress,
  compiledCalldata,
  chainId,
  nonce,
  tip,
  resourceBounds,
  paymasterData,
  nonceDataAvailabilityMode,
  feeDataAvailabilityMode,
  accountDeploymentData,
  proofFacts
);
```

Omit `proofFacts` or pass `[]` for the standard invoke-v3 hash.

## License

MIT OR Apache-2.0
