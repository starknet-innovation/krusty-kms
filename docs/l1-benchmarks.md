# Starknet L1 signing time

Median milliseconds for a complete signing call on 2026-12-16. The call
starts with the mnemonic and ends with a self-verified authorization.
The two 128f schemes are faster here and send more than twice as many bytes.
Choose the scheme required by the network. Run signing outside the UI thread.

| Scheme | Auth bytes | Native | Serial native | Node WASM | Desktop Chromium WASM | Physical phone |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| SLH-DSA-SHA2-128s | 7,889 | 9.491 | 98.935 | 315.815 | 451.6 | Pending |
| SLH-BLAKE2s-128s | 7,889 | 23.203 | 245.338 | 300.339 | 287.1 | Pending |
| SLH-BLAKE2s-128f | 17,121 | 4.320 | 12.731 | 15.999 | 16.5 | Pending |
| SLH-DSA-SHA2-128f | 17,121 | 2.176 | 5.413 | 21.022 | 20.0 | Pending |

No physical phone was connected. The browser test used a narrow viewport on
the same Mac. A phone measurement is still needed for each row of #326.
Tag 4 is implemented and benchmarked independently of node support.

## Measurement conditions

- Apple M5 Max, 18 logical CPUs, 64 GiB, macOS 27.3 arm64. Rust 1.96.0
  release, default Rayon pool for native, `--no-default-features` for serial.
  Native workers compute independent FORS trees, XMSS layers and, for
  128s, batches of XMSS leaves. Node 22.22.3 and headless desktop Chromium
  160.0.8195.19 used the same single-threaded web build from wasm-pack
  0.15.0 and wasm-bindgen 0.2.127.
- Public BIP-39 test mnemonic (eleven `abandon` words and `about`), empty
  passphrase, account zero. Each of 13 calls signs the sample number repeated
  32 times, starting at zero. Discard the first two and report the sixth of
  eleven sorted times. Every returned signature is checked again outside
  the timer. [Raw samples](benchmarks/l1-2026-12-16.json) include the tails.
- Includes PBKDF2, key derivation, signing, self-verification and output
  construction, including hex and the JS boundary for WASM. Excludes module
  load, worker startup, transaction construction, RPC and UI time. Warm
  latencies on a shared developer machine are observations, not guarantees.
  Browser timer resolution and runtime optimization affect the results.

In a separate serial release run, an external Rust allocation counter wrapped
the system allocator. It counted calls to `alloc` around
`l1_authorize_tx_from_seed(&[7; 64], scheme, 0, &[17; 32])`, excluding process
startup and the extra verification. Before the SLH changes, the signer
allocated 4,961,172 times for SLH-BLAKE2s-128s. The optimized signer made
two allocations per scheme, one for the wiping signature buffer and one
for the authorization. This count excludes mnemonic handling and worker
scheduling.
See the [memory design](design/2026-12-16-starknet-l1-wallets.md).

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
