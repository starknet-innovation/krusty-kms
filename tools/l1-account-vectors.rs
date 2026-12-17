//! Public devnet oracle for tools/l1-wallet-vectors.py. Build as an example
//! in ledger_core at 394f72f. Only feed the public fixture inputs.
use ledger_core::authorization::{SignatureScheme, SigningKey};
use ledger_core::encoding::Encode;
use ledger_core::transaction::TxHash;
use std::io::{Read, Write};

fn main() {
    let input = std::io::stdin();
    let mut reader = input.lock();
    let mut tag = [0; 1];
    let mut seed = [0; 48];
    let mut hash = [0; 32];
    reader.read_exact(&mut tag).unwrap();
    reader.read_exact(&mut seed).unwrap();
    reader.read_exact(&mut hash).unwrap();
    let scheme = SignatureScheme::ALL
        .into_iter()
        .find(|scheme| scheme.encode() == tag)
        .expect("test scheme must be supported by the pinned node");
    let key = SigningKey::from_seed(scheme, &seed).unwrap();
    let tx_hash = TxHash::from(hash);
    let auth = key.authorize_tx(&tx_hash).unwrap();
    auth.verify_tx(&key.address(), &tx_hash).unwrap();
    let output = std::io::stdout();
    let mut writer = output.lock();
    writer.write_all(&key.address().encode()).unwrap();
    writer.write_all(&auth.encode()).unwrap();
}
