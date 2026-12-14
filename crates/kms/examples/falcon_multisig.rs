//! Generate the snforge fixtures. Public test seeds only. Never fund this account.
use krusty_kms::pq_account::{
    multisig::FalconPolicy, pq_public_key_from_seed, sign_pq_hash_from_seed, PqScheme::Falcon512,
};
use krusty_kms::selector_from_name;
use krusty_kms_common::Result;
use krusty_kms_crypto::poseidon_hash_many as hash;
use starknet_types_core::felt::Felt;

const ACCOUNT: Felt = Felt::from_hex_unchecked("0x12345");

// OZ SRC9 v2 message for a single policy update on the test chain.
fn outside_hash(new_policy: &FalconPolicy) -> Felt {
    let domain = hash(&[
        Felt::from_hex_unchecked(
            "0x1ff2f602e42168014d405a94f75e8a93d640751d71d16311266e140d8b0a210",
        ),
        Felt::from_bytes_be_slice(b"Account.execute_from_outside"),
        Felt::TWO,
        42u32.into(),
        Felt::ONE,
    ]);
    let call = hash(&[
        Felt::from_hex_unchecked(
            "0x3635c7f2a7ba93844c0d064e18e487f35ab90f7c39d00f186a781fc3f0c2ca9",
        ),
        ACCOUNT,
        selector_from_name("set_policy"),
        hash(&new_policy.calldata()),
    ]);
    let message = hash(&[
        Felt::from_hex_unchecked(
            "0x312b56c05a7965066ddbda31c016d8d05afc305071c0ca3cdc2192c3c2f1f0f",
        ),
        Felt::from_bytes_be_slice(b"ANY_CALLER"),
        Felt::ONE,
        Felt::ZERO,
        100u32.into(),
        hash(&[call]),
    ]);
    hash(&[
        Felt::from_bytes_be_slice(b"StarkNet Message"),
        domain,
        ACCOUNT,
        message,
    ])
}

fn approvals(
    policy: &FalconPolicy,
    revision: u64,
    message: Felt,
    indices: &[u8],
) -> Result<Vec<Felt>> {
    let digest = policy.digest(ACCOUNT, revision, message);
    let mut shares = Vec::new();
    for &index in indices {
        let share = sign_pq_hash_from_seed(&[index + 1; 64], Falcon512, 0, &digest)?;
        shares.push((u32::from(index), share));
    }
    policy.assemble(ACCOUNT, revision, message, &shares)
}

fn main() -> Result<()> {
    let mut owners = Vec::new();
    for i in 1..=5 {
        owners.push(pq_public_key_from_seed(&[i; 64], Falcon512, 0)?);
    }
    let small = FalconPolicy::new(2, &owners[..3])?;
    let large = FalconPolicy::new(3, &owners)?;
    for data in [
        large.calldata(),
        approvals(&small, 0, Felt::ONE, &[2, 0])?,
        approvals(&large, 0, Felt::ONE, &[4, 2, 0])?,
        approvals(&small, 0, outside_hash(&large), &[2, 0])?,
        approvals(&large, 1, Felt::ONE, &[4, 2, 0])?,
        approvals(&FalconPolicy::new(1, &owners)?, 0, Felt::ONE, &[3])?,
    ] {
        println!("{}", data.len());
        for word in data {
            println!("{word:#x}");
        }
    }
    Ok(())
}
