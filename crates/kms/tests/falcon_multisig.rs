use krusty_kms::pq_account::{multisig::FalconPolicy, FALCON_PUBLIC_KEY_FELTS};
use starknet_types_core::felt::Felt;

#[test]
fn rejects_bad_policies() {
    let mut key = vec![Felt::ZERO; FALCON_PUBLIC_KEY_FELTS];
    assert!(FalconPolicy::new(1, &[key.clone()]).is_err());
    key[0] = Felt::ONE;
    let owner = std::slice::from_ref(&key);
    assert!(FalconPolicy::new(1, owner).is_ok());
    assert!(FalconPolicy::new(0, owner).is_err());
    assert!(FalconPolicy::new(2, owner).is_err());
    assert!(FalconPolicy::new(2, &[key.clone(), key.clone()]).is_err());
    let keys: Vec<_> = (1..=9u32)
        .map(|i| vec![Felt::from(i); FALCON_PUBLIC_KEY_FELTS])
        .collect();
    assert!(FalconPolicy::new(4, &keys[..5]).is_err());
    assert!(FalconPolicy::new(3, &keys).is_err());
    key[0] = Felt::MAX;
    assert!(FalconPolicy::new(1, &[key]).is_err());
}

#[cfg(feature = "pq-falcon")]
#[test]
fn binds_each_approval_to_policy_account_revision_and_message() -> krusty_kms_common::Result<()> {
    use krusty_kms::pq_account::{
        pq_public_key_from_seed, sign_pq_hash_from_seed, PqScheme::Falcon512,
    };
    let keys = [
        pq_public_key_from_seed(&[1; 64], Falcon512, 0)?,
        pq_public_key_from_seed(&[2; 64], Falcon512, 0)?,
    ];
    let policy = FalconPolicy::new(2, &keys)?;
    // Two deployments of the same class and policy, differing only in public address salt.
    let address = policy.address(&Felt::ONE, &krusty_kms::hash_elements(&keys[0]))?;
    let other_address = policy.address(&Felt::ONE, &krusty_kms::hash_elements(&keys[1]))?;
    assert_ne!(address, other_address);
    let hash = Felt::ONE;
    let digest = policy.digest(address, 0, hash);
    let a = (0, sign_pq_hash_from_seed(&[1; 64], Falcon512, 0, &digest)?);
    let b = (1, sign_pq_hash_from_seed(&[2; 64], Falcon512, 0, &digest)?);
    let assemble = |shares: &[_]| policy.assemble(address, 0, hash, shares);
    assert!(assemble(std::slice::from_ref(&a)).is_err());
    assert!(assemble(&[a.clone(), a.clone()]).is_err());
    assert!(assemble(&[a.clone(), (2, b.1.clone())]).is_err());
    assert!(assemble(&[a.clone(), (1, a.1.clone())]).is_err());
    let mut sig = assemble(&[b, a])?;
    assert_eq!(sig.len(), 124);
    assert_eq!(sig[2], Felt::ZERO);
    assert!(policy.verify(address, 0, hash, &sig));
    assert!(!policy.verify(address, 1, hash, &sig));
    assert!(!policy.verify(other_address, 0, hash, &sig));
    assert!(!policy.verify(address, 0, Felt::TWO, &sig));
    assert_ne!(
        digest,
        FalconPolicy::new(1, &keys)?.digest(address, 0, hash)
    );
    sig[2] = Felt::MAX;
    assert!(!policy.verify(address, 0, hash, &sig));
    assert!(!policy.verify(address, 0, hash, &[]));
    Ok(())
}
