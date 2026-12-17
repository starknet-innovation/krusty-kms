//! A transaction as the public node takes it.

use super::codec::{decode_error, hash, invalid, malformed, Reader};
use super::{ActionBody, SignerSet, ACTION_HASH_TAG, L1_MAX_TRANSACTION_BYTES};
use crate::l1_account::{l1_address, l1_verify_tx, L1Scheme, L1_PUBLIC_KEY_BYTES};
use krusty_kms_common::{KmsError, Result};

/// The kind byte of an action.
const KIND_ACTION: u8 = 0;

/// A signed Starknet L1 transaction for `spq_submitTransaction`.
///
/// ```text
/// kind (1 byte, 0) || body || signer set (1 byte, the body's)
///   || owner's authorization, when the set has the owner
///   || guardian's authorization, when the set has the guardian
/// ```
///
/// An authorization is what [`l1_authorize_tx`](crate::l1_authorize_tx)
/// returns for the body's [`tx_hash`](ActionBody::tx_hash).
///
/// Encoding and decoding verify each signature over the same body. Each
/// role can use a different scheme. Check network membership of the schemes
/// and active keys for the roles with trusted state using
/// [`super::NetworkRules::verify_transaction`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// What the signers approved.
    pub body: ActionBody,
    /// The owner's authorization, present unless the guardian signs alone.
    pub owner: Option<Vec<u8>>,
    /// The guardian's authorization, present unless the owner signs alone.
    pub guardian: Option<Vec<u8>>,
}

impl Transaction {
    pub(super) fn verify(&self, digest: &[u8; 32]) -> Result<()> {
        verify(
            self.body.signer_set,
            digest,
            self.owner.as_deref(),
            self.guardian.as_deref(),
        )
    }

    /// Verify and encode the complete transaction in canonical form.
    ///
    /// # Errors
    ///
    /// Invalid body, incorrect roles, unknown scheme,
    /// malformed authorization or signature failure.
    pub fn encode(&self) -> Result<Vec<u8>> {
        assemble(
            self.body.signer_set,
            &self.body.encode()?,
            self.owner.as_deref(),
            self.guardian.as_deref(),
        )
    }

    /// Verify signatures and assemble a transaction from borrowed buffers.
    /// This validates the body and uses its exact bytes for hashing and output.
    /// Only the result owns a copy of the authorizations.
    ///
    /// # Errors
    ///
    /// As [`ActionBody::decode`] and [`Self::encode`].
    pub fn encode_parts(
        body: &[u8],
        owner: Option<&[u8]>,
        guardian: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let set = ActionBody::decode(body)?.signer_set;
        assemble(set, body, owner, guardian)
    }

    /// Decode exactly one canonical transaction. Check lengths, signer set
    /// and trailing bytes before hashing or copying either authorization.
    ///
    /// # Errors
    ///
    /// Malformed bytes or any violation of [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > L1_MAX_TRANSACTION_BYTES {
            return Err(malformed("oversized transaction"));
        }
        let mut reader = Reader::new(bytes);
        let kind = reader.u8()?;
        if kind != KIND_ACTION {
            return Err(malformed(format!("kind byte {kind}")));
        }
        let body = ActionBody::read(&mut reader)?;
        let end = bytes.len() - reader.remaining();
        let set = SignerSet::from_byte(reader.u8()?)?;
        if set != body.signer_set {
            return Err(malformed("signer set mismatch"));
        }
        let mut authorization = |named: bool| named.then(|| read_authorization(&mut reader));
        let owner = authorization(set != SignerSet::Guardian).transpose()?;
        let guardian = authorization(set != SignerSet::Owner).transpose()?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the transaction"));
        }
        let digest = hash(ACTION_HASH_TAG, &bytes[1..end]);
        verify(set, &digest, owner, guardian).map_err(decode_error)?;
        Ok(Self {
            body,
            owner: owner.map(<[u8]>::to_vec),
            guardian: guardian.map(<[u8]>::to_vec),
        })
    }
}

fn assemble(
    set: SignerSet,
    body: &[u8],
    owner: Option<&[u8]>,
    guardian: Option<&[u8]>,
) -> Result<Vec<u8>> {
    verify(set, &hash(ACTION_HASH_TAG, body), owner, guardian)?;
    let owner = owner.unwrap_or_default();
    let guardian = guardian.unwrap_or_default();
    // The role and length checks above bound all three slices.
    let len = 2 + body.len() + owner.len() + guardian.len();
    assert!(len <= L1_MAX_TRANSACTION_BYTES);
    let mut out = Vec::with_capacity(len);
    out.push(KIND_ACTION);
    out.extend_from_slice(body);
    out.push(set.byte());
    out.extend_from_slice(owner);
    out.extend_from_slice(guardian);
    assert_eq!(out.len(), len);
    Ok(out)
}

fn verify(
    set: SignerSet,
    digest: &[u8; 32],
    owner: Option<&[u8]>,
    guardian: Option<&[u8]>,
) -> Result<()> {
    let named = (set != SignerSet::Guardian, set != SignerSet::Owner);
    if (owner.is_some(), guardian.is_some()) != named {
        return Err(invalid("authorizations do not match signer set"));
    }
    // Reject a malformed second authorization before verifying the first.
    for authorization in [owner, guardian].into_iter().flatten() {
        authorization_parts(authorization)?;
    }
    for authorization in [owner, guardian].into_iter().flatten() {
        if !l1_verify_tx(authorization, digest)? {
            return Err(KmsError::CryptoError(
                "invalid Starknet L1 authorization".into(),
            ));
        }
    }
    Ok(())
}

/// Return the claimed key hash. Signature verification is a separate step.
pub(super) fn authorization_key(bytes: &[u8]) -> Result<(L1Scheme, [u8; 32])> {
    let (scheme, key) = authorization_parts(bytes)?;
    Ok((scheme, l1_address(scheme, key)))
}

fn authorization_parts(bytes: &[u8]) -> Result<(L1Scheme, &[u8; L1_PUBLIC_KEY_BYTES])> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or_else(|| invalid("empty authorization"))?;
    let scheme = L1Scheme::from_tag(tag)?;
    if bytes.len() != scheme.authorization_bytes() {
        return Err(invalid("authorization length mismatch"));
    }
    let key = rest
        .first_chunk::<L1_PUBLIC_KEY_BYTES>()
        .expect("length checked");
    Ok((scheme, key))
}

fn read_authorization<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8]> {
    let tag = reader.peek()?;
    let scheme = L1Scheme::from_tag(tag)
        .map_err(|_| malformed(format!("authorization scheme tag {tag}")))?;
    reader.bytes(scheme.authorization_bytes())
}
