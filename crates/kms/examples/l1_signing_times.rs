//! Times Starknet L1 key derivation, signing and verification under each
//! scheme, from a mnemonic, as a wallet calls them.
//!
//! ```text
//! cargo run --release -p krusty-kms --example l1_signing_times
//! ```
//!
//! The numbers in `docs/l1-signing-times.md` come from this program and from
//! `tools/l1-signing-times.mjs`, which times the WASM build the same way.

use std::time::Instant;

use krusty_kms::{l1_authorize_tx, l1_public_key, l1_verify_tx, L1Scheme};

/// The BIP-39 test mnemonic: public, never a wallet.
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// The median of `runs` timings of `call`, in milliseconds, and its last value.
fn median_ms<T>(runs: usize, mut call: impl FnMut() -> T) -> (f64, T) {
    assert!(runs > 0, "at least one run");
    let mut times = Vec::with_capacity(runs);
    let mut last = None;
    for _ in 0..runs {
        let start = Instant::now();
        last = Some(call());
        times.push(start.elapsed().as_secs_f64() * 1_000.0);
    }
    times.sort_by(f64::total_cmp);
    (times[runs / 2], last.expect("at least one run"))
}

fn main() -> Result<(), String> {
    let tx_hash = [7u8; 32];
    println!("| Scheme | Tag | Public key | Sign | Verify | Authorization |");
    println!("|---|---|---|---|---|---|");
    for tag in 1..=4u8 {
        let scheme = L1Scheme::from_tag(tag).map_err(|error| error.to_string())?;
        let (key_ms, key) = median_ms(11, || l1_public_key(MNEMONIC, None, scheme, 0));
        key.map_err(|error| error.to_string())?;
        let (sign_ms, authorization) =
            median_ms(11, || l1_authorize_tx(MNEMONIC, None, scheme, 0, &tx_hash));
        let authorization = authorization.map_err(|error| error.to_string())?;
        let (verify_ms, valid) = median_ms(21, || l1_verify_tx(&authorization, &tx_hash));
        if !valid.map_err(|error| error.to_string())? {
            return Err(format!("the authorization of tag {tag} does not verify"));
        }
        println!(
            "| {} | {tag} | {key_ms:.1} ms | {sign_ms:.1} ms | {verify_ms:.2} ms | {} bytes |",
            scheme.name(),
            authorization.len()
        );
    }
    Ok(())
}
