//! Native Falcon account in `contracts/falcon_multisig`. Each owner independently
//! checks the proposed operation, then signs the same policy-bound digest with
//! [`super::sign_pq_hash`]. Only public material reaches the assembler.
//! The caller must obtain the policy and revision from a trusted account read.

use super::{falcon, FALCON_SIGNATURE_FELTS};
use crate::calculate_contract_address;
use krusty_kms_common::{KmsError, Result};
use krusty_kms_crypto::poseidon_hash_many;
use starknet_types_core::felt::Felt;

/// Immutable snapshot of the ordered owner list and required signature count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FalconPolicy {
    threshold: u32,
    owners: Vec<Vec<Felt>>,
}

fn invalid(reason: &str) -> KmsError {
    KmsError::MultisigError(reason.into())
}

impl FalconPolicy {
    /// Owner indices start at zero and follow the supplied order.
    ///
    /// # Errors
    /// Requires 1–8 distinct, canonical nonzero keys and a threshold from
    /// one to the smaller of three and the owner count. Verify key possession
    /// separately before accepting a new owner.
    pub fn new(threshold: u32, owners: &[Vec<Felt>]) -> Result<Self> {
        if !(1..=3).contains(&threshold) || threshold as usize > owners.len() || owners.len() > 8 {
            return Err(invalid("invalid Falcon threshold or owner count"));
        }
        for (i, key) in owners.iter().enumerate() {
            if !falcon::valid_public_key(key) || owners[..i].contains(key) {
                return Err(invalid("invalid or duplicate Falcon owner"));
            }
        }
        Ok(Self {
            threshold,
            owners: owners.to_vec(),
        })
    }

    /// Constructor and self-call `set_policy` arguments, including the flat array length.
    pub fn calldata(&self) -> Vec<Felt> {
        let keys = self.owners.iter().flatten();
        let mut data = vec![
            self.threshold.into(),
            Felt::from((self.owners.len() * falcon::PUBLIC_KEY_FELTS) as u32),
        ];
        data.extend(keys);
        data
    }

    /// Counterfactual DEPLOY_ACCOUNT address for a caller-supplied class and salt.
    ///
    /// # Errors
    /// Propagates [`calculate_contract_address`] errors.
    pub fn address(&self, class_hash: &Felt, salt: &Felt) -> Result<Felt> {
        calculate_contract_address(salt, class_hash, &self.calldata(), &Felt::ZERO)
    }

    /// Bind a locally verified transaction or SRC6 message hash to this account
    /// and policy. Revision starts at zero and increments on every policy change.
    /// For typed messages, verify the chain and application domain before signing.
    pub fn digest(&self, account: Felt, revision: u64, hash: Felt) -> Felt {
        poseidon_hash_many(&[
            Felt::from_bytes_be_slice(b"KrustyFalconV1"),
            account,
            revision.into(),
            poseidon_hash_many(&self.calldata()),
            hash,
        ])
    }

    /// Check independently submitted approvals in any order and encode the
    /// account signature. Supply the original hash, before [`Self::digest`].
    ///
    /// # Errors
    /// Rejects wrong counts, repeated or unknown indices and invalid signatures.
    pub fn assemble(
        &self,
        account: Felt,
        revision: u64,
        hash: Felt,
        approvals: &[(u32, Vec<Felt>)],
    ) -> Result<Vec<Felt>> {
        if approvals.len() != self.threshold as usize {
            return Err(invalid("expected exactly the Falcon threshold"));
        }
        let digest = self.digest(account, revision, hash);
        let mut ordered: Vec<_> = approvals.iter().collect();
        ordered.sort_unstable_by_key(|(index, _)| *index);
        let mut signature = vec![Felt::ONE, self.threshold.into()];
        let mut previous = None;
        for (index, share) in ordered {
            let key = self
                .owners
                .get(*index as usize)
                .ok_or_else(|| invalid("unknown Falcon owner"))?;
            if previous == Some(index) || !falcon::verify(key, &digest, share) {
                return Err(invalid("duplicate or invalid Falcon approval"));
            }
            signature.push((*index).into());
            signature.extend_from_slice(share);
            previous = Some(index);
        }
        Ok(signature)
    }

    /// Verify a serialized account signature against the original hash.
    pub fn verify(&self, account: Felt, revision: u64, hash: Felt, signature: &[Felt]) -> bool {
        let width = FALCON_SIGNATURE_FELTS + 1;
        if signature.len() != 2 + self.threshold as usize * width
            || signature[..2] != [Felt::ONE, self.threshold.into()]
        {
            return false;
        }
        let digest = self.digest(account, revision, hash);
        let mut next = 0;
        for entry in signature[2..].chunks_exact(width) {
            let Ok(index) = u32::try_from(entry[0]) else {
                return false;
            };
            let Some(key) = self.owners.get(index as usize) else {
                return false;
            };
            if index < next || !falcon::verify(key, &digest, &entry[1..]) {
                return false;
            }
            next = index + 1;
        }
        true
    }
}
