//! End-to-end signing latency. Run with `cargo run --release -p krusty-kms --example l1_benchmark`.
//! Uses only the public BIP-39 test mnemonic. No keys or signatures are printed.

use krusty_kms::{l1_authorize_tx, l1_verify_tx, L1Scheme};
use std::time::Instant;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const WARMUP: u8 = 2;
const SAMPLES: u8 = 11;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for tag in 1..=4 {
        let scheme = L1Scheme::from_tag(tag)?;
        let mut times_ms = Vec::with_capacity(usize::from(SAMPLES));
        for sample in 0..WARMUP + SAMPLES {
            let hash = [sample; 32];
            let start = Instant::now();
            let authorization = l1_authorize_tx(MNEMONIC, None, scheme, 0, &hash)?;
            let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
            assert_eq!(authorization.len(), scheme.authorization_bytes());
            assert!(l1_verify_tx(&authorization, &hash)?);
            if sample >= WARMUP {
                times_ms.push(elapsed_ms);
            }
        }
        times_ms.sort_by(f64::total_cmp);
        println!(
            "{}  {} B  median {:.3} ms  samples_ms {times_ms:.3?}",
            scheme.name(),
            scheme.authorization_bytes(),
            times_ms[times_ms.len() / 2],
        );
    }
    Ok(())
}
