//! A transaction as a node takes it: a body with the authorizations of its
//! signer set.

use super::codec::{malformed, Reader};
use super::{L1ActionBody, L1SignerSet};
use crate::l1_account::{l1_verify_tx, L1Scheme};
use krusty_kms_common::{KmsError, Result};

/// The kind byte of an action, the one kind of transaction there is.
const KIND_ACTION: u8 = 0;

/// A signed Starknet L1 transaction: what a node's `spq_submitTransaction`
/// takes, once encoded.
///
/// ```text
/// kind (1 byte, 0) || body || signer set (1 byte, the body's)
///   || owner's authorization, when the set has the owner
///   || guardian's authorization, when the set has the guardian
/// ```
///
/// An authorization is what [`l1_authorize_tx`](crate::l1_authorize_tx)
/// returns for the body's [`tx_hash`](L1ActionBody::tx_hash).
///
/// [`Self::encode`] and [`Self::decode`] hold a transaction to the same
/// rules: its body is valid, it carries exactly the authorizations its
/// signer set names, and each verifies on the body's hash. That says the
/// keys in the authorizations signed this body. It does not say they are the
/// account's or the guardian's keys: the account's definition, in the
/// network's state, says that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1Transaction {
    /// What the signers approved.
    pub body: L1ActionBody,
    /// The owner's authorization: present unless the guardian signs alone.
    pub owner: Option<Vec<u8>>,
    /// The guardian's authorization: present when the signer set has the
    /// guardian.
    pub guardian: Option<Vec<u8>>,
}

impl L1Transaction {
    /// The authorizations, the owner's first.
    fn authorizations(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.owner.iter().chain(&self.guardian)
    }

    /// Whether the authorizations are those of the body's signer set, and
    /// each verifies on the body's hash.
    fn verify(&self) -> Result<()> {
        let set = self.body.signer_set;
        let named = (set != L1SignerSet::Guardian, set != L1SignerSet::Owner);
        if (self.owner.is_some(), self.guardian.is_some()) != named {
            return Err(KmsError::SerializationError(
                "Starknet L1 transaction: the authorizations are not those of the signer set"
                    .to_string(),
            ));
        }
        let tx_hash = self.body.tx_hash()?;
        for authorization in self.authorizations() {
            if !l1_verify_tx(authorization, &tx_hash)? {
                return Err(KmsError::CryptoError(
                    "Starknet L1 transaction: an authorization does not verify on the body's hash"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// The transaction's canonical encoding.
    ///
    /// # Errors
    ///
    /// As [`L1ActionBody::check`] for the body.
    /// [`KmsError::SerializationError`] if an authorization the signer set
    /// names is missing, or one it does not name is present.
    /// [`KmsError::CryptoError`] if an authorization does not verify on the
    /// body's hash, and [`KmsError::InvalidDerivationPath`] if it carries a
    /// scheme tag this build does not know.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.verify()?;
        let mut out = vec![KIND_ACTION];
        out.extend_from_slice(&self.body.encode()?);
        out.push(self.body.signer_set.byte());
        for authorization in self.authorizations() {
            out.extend_from_slice(authorization);
        }
        Ok(out)
    }

    /// The transaction that `bytes` encode: all of them, in canonical form.
    /// Takes untrusted bytes. Both signatures are verified, which costs a
    /// few thousand hash calls each.
    ///
    /// # Errors
    ///
    /// [`KmsError::DeserializationError`] for bytes that are no
    /// transaction's encoding: malformed, of a body that breaks a rule, or
    /// with an authorization of a scheme this build does not know.
    /// [`KmsError::CryptoError`] if an authorization does not verify on the
    /// body's hash.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let kind = reader.u8()?;
        if kind != KIND_ACTION {
            return Err(malformed(format!("kind byte {kind}")));
        }
        let body = L1ActionBody::read(&mut reader)?;
        let set = L1SignerSet::from_byte(reader.u8()?)?;
        if set != body.signer_set {
            return Err(malformed(
                "the authorizations are not of the body's signer set",
            ));
        }
        let mut authorization = |named: bool| named.then(|| read_authorization(&mut reader));
        let owner = authorization(set != L1SignerSet::Guardian).transpose()?;
        let guardian = authorization(set != L1SignerSet::Owner).transpose()?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the transaction"));
        }
        let transaction = Self {
            body,
            owner,
            guardian,
        };
        transaction.verify()?;
        Ok(transaction)
    }
}

/// An authorization, whose first byte fixes its length.
fn read_authorization(reader: &mut Reader<'_>) -> Result<Vec<u8>> {
    let tag = reader.peek()?;
    let scheme = L1Scheme::from_tag(tag)
        .map_err(|_| malformed(format!("authorization scheme tag {tag}")))?;
    Ok(reader.bytes(scheme.authorization_bytes())?.to_vec())
}

#[cfg(test)]
mod tests;
