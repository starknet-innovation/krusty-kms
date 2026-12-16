//! Reference vectors for `crates/kms/tests/fixtures/l1_account_vectors.json`.
//!
//! Not built here, so nothing checks that it still compiles. Copy to
//! `crates/ledger_core/examples/l1_vectors.rs` in a checkout of
//! starkware-libs/starknet-l1 and run
//! `cargo run --release -p ledger_core --example l1_vectors > l1_account_vectors.json`.
//!
//! The fixture was made at commit 1a63e2c, the first with four schemes. That
//! commit was not in the public repository then, whose `main` was at 3de81e7
//! with tags 1 and 2; the rows of those two tags are the same at both.
//!
//! `ledger_core` takes its tag 1 and tag 4 schemes from the RustCrypto `slh-dsa` crate. OpenSSL
//! 4.1.1 reproduces SLH-DSA-SHA2-128s keys and authorizations from a keygen seed, and
//! SLH-DSA-SHA2-128f ones with `SLH-DSA-SHA2-128f` as the algorithm name:
//!
//! ```text
//! openssl genpkey -algorithm SLH-DSA-SHA2-128s -pkeyopt hexseed:<seed> -out key.pem
//! openssl pkeyutl -sign -rawin -inkey key.pem -in <tx_hash as 32 raw bytes> -out sig.bin \
//!   -pkeyopt hexcontext-string:<hex of "SNPQ/TX-AUTHORIZATION/v0"> -pkeyopt deterministic:1
//! ```
//!
//! The authorization is `tag || public key || sig.bin`; the public key is the last 32 bytes of
//! `openssl pkey -in key.pem -pubout -outform DER`.
use ledger_core::authorization::{SignatureScheme, SigningKey};
use ledger_core::encoding::Encode;
use ledger_core::hash::Digest;
use ledger_core::transaction::TxHash;
use sha2::Digest as _;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> String {
    hex(&sha2::Sha256::digest(bytes))
}

fn main() {
    let cases: [(u8, u8); 2] = [(3, 7), (0xa5, 0x11)];
    let mut out = Vec::new();
    for (seed_start, hash_start) in cases {
        let seed: [u8; 48] = core::array::from_fn(|i| seed_start.wrapping_add((i as u8).wrapping_mul(7)));
        let hash: [u8; 32] = core::array::from_fn(|i| hash_start.wrapping_add((i as u8).wrapping_mul(13)));
        for scheme in SignatureScheme::ALL {
            let key = SigningKey::from_seed(scheme, &seed).unwrap();
            let authorization = key.authorize_tx(&TxHash(Digest(hash))).unwrap();
            let bytes = authorization.encode();
            out.push(format!(
                "  {{\"tag\": {}, \"seed\": \"{}\", \"tx_hash\": \"{}\", \"public_key\": \"{}\", \"address\": \"{}\", \"authorization_sha256\": \"{}\"}}",
                bytes[0], hex(&seed), hex(&hash), hex(key.public_key().as_bytes()),
                hex(&key.address().encode()), sha256(&bytes)
            ));
        }
    }
    println!("[\n{}\n]", out.join(",\n"));
}
