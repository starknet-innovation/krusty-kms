# Starknet L1 signing time

Median milliseconds for a complete signing call on 2026-12-17 at `4e892b2`.
The call starts with the mnemonic and ends with a self-verified authorization.
The two 128f schemes are faster here and send more than twice as many bytes.
Choose the scheme required by the network. Run signing outside the UI thread.

| Scheme | Auth bytes | Native | Serial native | Node WASM | Desktop Chromium WASM | Physical phone |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| SLH-DSA-SHA2-128s | 7,889 | 7.471 | 93.175 | 309.863 | 320.2 | Pending |
| SLH-BLAKE2s-128s | 7,889 | 17.891 | 229.283 | 250.645 | 243.4 | Pending |
| SLH-BLAKE2s-128f | 17,121 | 2.973 | 11.684 | 13.612 | 13.4 | Pending |
| SLH-DSA-SHA2-128f | 17,121 | 1.697 | 5.366 | 16.104 | 17.3 | Pending |

No physical phone was connected. The browser test used a 390 × 844 viewport
on the same Mac. A phone measurement is still needed for each row of #326.

## Measurement conditions

- Apple M5 Max, 18 logical CPUs, 64 GiB, macOS 27.3 arm64. Rust 1.96.0
  release, default Rayon pool for native, `--no-default-features` for serial.
  Native workers compute independent FORS trees, XMSS layers and, for
  128s, batches of XMSS leaves. Node 22.22.3 and desktop Chromium Headless
  Shell 149.0.7827.55 used the same single-threaded web build from wasm-pack
  0.15.0 and wasm-bindgen 0.2.127.
- Public BIP-39 test mnemonic (eleven `abandon` words and `about`), empty
  passphrase, account zero. Each of 13 calls signs the sample number repeated
  32 times, starting at zero. Discard the first two and report the sixth of
  eleven sorted times. Every returned signature is checked again outside
  the timer. [Raw samples](benchmarks/l1-2026-12-17.json) include the tails.
- Includes PBKDF2, key derivation, signing, self-verification and output
  construction, including hex and the JS boundary for WASM. Excludes module
  load, worker startup, transaction construction, RPC and UI time.
  Machine load, browser timer resolution and runtime optimization all
  affect these measurements.

## CPU work

The serial benchmark retired a median of 93.26 billion instructions on
`9e06d86`, 75.44 billion on `cb2d8aa` and 68.95 billion on `4e892b2`.
That is 26.1% less work by this measure than on `9e06d86`. The comparison
uses the same four-scheme runner and locked release builds at each revision.
Copy the example from `4e892b2` when measuring `9e06d86`.

On macOS, run `/usr/bin/time -l target/release/examples/l1_benchmark`
after building the serial example below. Rotate the order of the three
executables across three rounds. The instruction count covers the entire
process, including warmups and the extra verification. It helps separate
CPU work from time spent waiting to run on a busy host.

## Allocation cost from a seed

Each entry gives **allocator calls / cumulative bytes requested** per
authorization. The serial release signer now writes directly into one
guarded output buffer. See the [memory design](design/2026-12-16-starknet-l1-wallets.md).

| Scheme | Main `9e06d86` | Previous draft `cb2d8aa` | `4e892b2` |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | 4,533 / 4,316,249 | 2 / 15,745 | 1 / 7,889 |
| SLH-BLAKE2s-128s | 4,961,172 / 323,519,369 | 2 / 15,745 | 1 / 7,889 |
| SLH-BLAKE2s-128f | 246,020 / 16,063,065 | 2 / 34,209 | 1 / 17,121 |
| SLH-DSA-SHA2-128f | 893 / 288,265 | 2 / 34,209 | 1 / 17,121 |

A separate Rust process wrapped the system allocator. Reset both counters
just before `l1_authorize_tx_from_seed(&[7; 64], scheme, 0, &[17; 32])`.
Count `alloc`, `alloc_zeroed` and `realloc` with their requested sizes.
Read both counters immediately after the call, then verify the result.
All three repetitions agreed. This excludes mnemonic handling, worker
scheduling and the extra verification. The figures measure allocation
traffic. They do not measure peak resident memory or stack usage.

## Reproduce

```sh
cargo run --locked --release -p krusty-kms --example l1_benchmark
cargo run --locked --release -p krusty-kms --example l1_benchmark --no-default-features
bash tools/check.sh wasm
node tools/l1-benchmark/node.mjs
```

For a browser, stage just the runner and the generated package in a fresh
temporary directory. On a trusted local network, replace `127.0.0.1` with
the host's LAN address to serve a physical phone. Use no personal inputs.

```sh
stage="$(node tools/l1-benchmark/stage.mjs)"
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$stage"
```

Open the host's port 8000, tap **Run benchmark** and keep the tab in the
foreground. **View measurements** contains the sorted samples. Record the
device model, OS, browser version, power mode and commit alongside them.
Stop the server with Ctrl-C. All measurements stay in the page.
