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
- **Verification is fast on this machine**: about a millisecond at most, in
  both builds.
- **No phone is measured yet**, and nothing here says how much slower one is.
  Until you have measured on the oldest device you support, assume that
  signing under a 128s scheme can take seconds there.

## Measurements

One machine: Apple M4 Pro, macOS 27.3, 22 December 2026, Krusty at `b582c7c`.
Each figure is the median of 11 runs (21 for verification) of the call a
wallet makes. "Public key" and "Sign" start from the mnemonic, so both include
reading it and deriving the key. "Sign" also includes the library's own check
of the signature it returns. "Verify" takes the authorization and the hash.

### Native (Rust 1.95, release build)

| Scheme | Tag | Public key | Sign | Verify | Authorization |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 1 | 13.6 ms | 110.1 ms | 0.10 ms | 7889 bytes |
| SLH-BLAKE2s-128s | 2 | 30.0 ms | 256.5 ms | 0.24 ms | 7889 bytes |
| SLH-BLAKE2s-128f | 3 | 1.1 ms | 13.3 ms | 0.64 ms | 17121 bytes |
| SLH-DSA-SHA2-128f | 4 | 0.9 ms | 6.0 ms | 0.28 ms | 17121 bytes |

### WASM (Node 24.14, `wasm-pack` 0.13.1 release build, `wasm-opt` off)

| Scheme | Tag | Public key | Sign | Verify | Authorization |
|---|---|---|---|---|---|
| SLH-DSA-SHA2-128s | 1 | 42.4 ms | 349.1 ms | 0.42 ms | 7889 bytes |
| SLH-BLAKE2s-128s | 2 | 41.7 ms | 351.9 ms | 0.40 ms | 7889 bytes |
| SLH-BLAKE2s-128f | 3 | 2.2 ms | 19.0 ms | 1.01 ms | 17121 bytes |
| SLH-DSA-SHA2-128f | 4 | 2.2 ms | 19.0 ms | 1.06 ms | 17121 bytes |

On this CPU the SHA-2 schemes sign about twice as fast as the BLAKE2s ones
natively, because the `sha2` crate uses the CPU's SHA-2 instructions. Built
without them (`RUSTFLAGS='--cfg sha2_backend="soft"'`), the native example
signed in 302 ms and 16 ms under the SHA-2 schemes against 266 ms and 14 ms
under the BLAKE2s ones: the advantage is gone, as it is in WASM. Do not assume it on
a CPU without those instructions.

### Phone

Not measured.

## Limits

- One machine, one run of each program. Treat the figures as orders of
  magnitude, not as a benchmark of the schemes.
- The figures are medians of warm calls. When a key derivation was the first
  call of a fresh Node process, it took 50 ms under tag 1, against 42 to 45 ms
  for the calls after it, and 9 ms under tag 4, against 2.5 ms.
- Node is not a browser. A browser's WASM engine may differ, and a busy page
  will be slower.
- The programs time whole calls. They do not separate key derivation from
  signing.

## Reproduce

```sh
cargo run --release -p krusty-kms --example l1_signing_times

wasm-pack build crates/wasm --target web --out-dir pkg --mode no-install
node tools/l1-signing-times.mjs
```

`--mode no-install` stops `wasm-pack` from downloading a `wasm-bindgen`
program; leave it out if you have none installed. Nothing in CI runs the Node
script.

Both print the tables above in Markdown.
