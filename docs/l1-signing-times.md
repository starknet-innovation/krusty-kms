# Starknet L1 signing times

How long the Starknet L1 account operations take under each of the four
signature schemes, so a wallet can design its signing screen before it has a
device to measure on. See `krusty_kms::l1_account` for the operations.

## What to take from it

- **Signing under a 128s scheme is slow enough to show.** About a third of a
  second in the WASM build on a fast laptop CPU, against about 20 ms under a
  128f scheme. Run it off the UI thread, and show progress.
- **The 128f schemes trade size for time.** Their authorization is 17,121
  bytes against 7,889.
- **Verification is fast everywhere**, about a millisecond or less.
- **No phone is measured yet.** Expect a phone to be several times slower than
  the laptop below. Measure on the oldest device you support before fixing a
  design.

## Measurements

One machine: Apple M4 Pro, macOS, 22 December 2026, Krusty at `b582c7c`. Each
figure is the median of 11 runs (21 for verification) of the call a wallet
makes, starting from the mnemonic. "Public key" and "Sign" therefore both
include reading the mnemonic and deriving the key.

### Native (Rust 1.95, release build)

| Scheme | Tag | Public key | Sign | Verify | Authorization |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 1 | 13.6 ms | 110.1 ms | 0.10 ms | 7889 bytes |
| SLH-BLAKE2s-128s | 2 | 30.0 ms | 256.5 ms | 0.24 ms | 7889 bytes |
| SLH-BLAKE2s-128f | 3 | 1.1 ms | 13.3 ms | 0.64 ms | 17121 bytes |
| SLH-DSA-SHA2-128f | 4 | 0.9 ms | 6.0 ms | 0.28 ms | 17121 bytes |

### WASM (Node 24.14, `wasm-pack` release build)

| Scheme | Tag | Public key | Sign | Verify | Authorization |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 1 | 42.4 ms | 349.1 ms | 0.42 ms | 7889 bytes |
| SLH-BLAKE2s-128s | 2 | 41.7 ms | 351.9 ms | 0.40 ms | 7889 bytes |
| SLH-BLAKE2s-128f | 3 | 2.2 ms | 19.0 ms | 1.01 ms | 17121 bytes |
| SLH-DSA-SHA2-128f | 4 | 2.2 ms | 19.0 ms | 1.06 ms | 17121 bytes |

Natively the SHA-2 schemes are faster than the BLAKE2s ones. The gap is gone
in WASM. The likely cause is the CPU's SHA-2 instructions, which the native
build can use and WASM cannot; this was not verified.

### Phone

Not measured.

## Limits

- One machine, one run of each program. Treat the figures as orders of
  magnitude, not as a benchmark of the schemes.
- Node is not a browser. A browser's WASM engine may differ, and a busy page
  will be slower.
- The programs time whole calls. They do not separate key derivation from
  signing.

## Reproduce

```sh
cargo run --release -p krusty-kms --example l1_signing_times

wasm-pack build crates/wasm --target web --out-dir pkg
node tools/l1-signing-times.mjs
```

Both print the tables above in Markdown.
