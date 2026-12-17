//! Sign the public wallet requests from `bash tools/check.sh l1-devnet`.
//! All keys are public BIP-39 examples. Never fund these addresses on a real network.

use krusty_kms::l1_devnet::{ActionBody, Transaction, L1_MAX_TRANSACTION_BYTES};
use krusty_kms::{l1_address, l1_authorize_tx, l1_public_key, L1Scheme};
use krusty_kms_common::Result as KmsResult;
use serde_json::{json, Value};
use std::io::Read;

type Error = Box<dyn std::error::Error>;
const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ORIGINAL: u32 = 0;
const ROTATED: u32 = 1;
const GUARDIAN: u32 = 2;

fn hex(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn wallet(owner: L1Scheme, guardian: L1Scheme) -> KmsResult<Value> {
    let address = |scheme, index| {
        l1_public_key(MNEMONIC, None, scheme, index).map(|k| hex(l1_address(scheme, &k)))
    };
    Ok(json!({
        "scheme": owner.name(), "guardian_scheme": guardian.name(),
        "sender": address(owner, ORIGINAL)?, "recipient": hex([0x77; 32]),
        "rotated": address(owner, ROTATED)?, "guardian": address(guardian, GUARDIAN)?
    }))
}

// Only the setup uses the public node's genesis key. Check its signature,
// the implicit owner's address and the entire requested body.
fn verify_setup(scheme: L1Scheme, expected: &ActionBody) -> Result<Vec<u8>, Error> {
    let mut wire = Vec::new();
    std::io::stdin()
        .lock()
        .take((L1_MAX_TRANSACTION_BYTES + 1) as u64)
        .read_to_end(&mut wire)?;
    let tx = Transaction::decode(&wire)?;
    let owner = tx.owner.as_deref().ok_or("missing genesis owner")?;
    let (&tag, rest) = owner.split_first().ok_or("missing scheme")?;
    let public = rest.first_chunk().ok_or("missing genesis public key")?;
    if tx.body != *expected || tag != scheme.tag() || l1_address(scheme, public) != expected.sender
    {
        return Err("unexpected public watchtower setup".into());
    }
    Ok(wire)
}

fn transaction(
    scheme: L1Scheme,
    guardian_scheme: L1Scheme,
    signer: &str,
    request: &str,
) -> Result<Value, Error> {
    let body = ActionBody::from_wallet_json(request)?;
    if body.network != 42 {
        return Err("wrong devnet".into());
    }
    let digest = body.tx_hash()?;
    let wire = if signer == "genesis" {
        verify_setup(scheme, &body)?
    } else {
        let (owner, guardian) = match signer {
            "original" => (Some(ORIGINAL), None),
            "rotated" => (Some(ROTATED), None),
            "implicit" => (Some(GUARDIAN), None),
            "both" => (Some(ROTATED), Some(GUARDIAN)),
            "guardian" => (None, Some(GUARDIAN)),
            _ => return Err("unknown public test signer".into()),
        };
        let sign = |index| {
            let role_scheme = if index == GUARDIAN {
                guardian_scheme
            } else {
                scheme
            };
            l1_authorize_tx(MNEMONIC, None, role_scheme, index, &digest)
        };
        Transaction {
            body,
            owner: owner.map(sign).transpose()?,
            guardian: guardian.map(sign).transpose()?,
        }
        .encode()?
    };
    Ok(json!({"hash": hex(digest), "transaction": hex(wire)}))
}

fn main() -> Result<(), Error> {
    let mut args = std::env::args().skip(1);
    let scheme = L1Scheme::from_tag(args.next().ok_or("missing scheme")?.parse()?)?;
    let guardian = L1Scheme::from_tag(args.next().ok_or("missing guardian scheme")?.parse()?)?;
    let result = match (args.next().as_deref(), args.next(), args.next()) {
        (Some("wallet"), None, None) => wallet(scheme, guardian)?,
        (Some(signer), Some(request), None) => transaction(scheme, guardian, signer, &request)?,
        _ => return Err("expected wallet or a test signer and a wallet request".into()),
    };
    println!("{result}");
    Ok(())
}
