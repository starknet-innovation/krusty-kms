//! The body and the signed transaction as Krusty 4.3.0 released them: with a
//! priority after the price. The network dropped the field, and no node
//! reads this format. The types keep what they did in 4.3.0, byte for byte,
//! until the next major version removes them.
#![allow(deprecated)]

use super::codec::{malformed, Reader};
use super::signed::{decode_signed, encode_signed};
use super::{
    action_broken_rule, hash_of_encoding, read_action, read_version, unbroken, write_body, L1Action,
};
use krusty_kms_common::Result;

/// A body in the format of Krusty 4.3.0, which has a priority.
///
/// The network no longer reads this format. Use
/// [`L1TransactionBody`](super::L1TransactionBody), which has the same fields
/// but for `priority`. The new type's `price` is what the transaction pays and
/// not the most it may pay, so choose it again rather than copy it.
///
/// Do not sign this body's hash. The two formats have the same version byte
/// and hash tag, so if its bytes also read as a body of the new format, the
/// signature authorizes that other body.
#[deprecated(
    since = "4.4.0",
    note = "the network dropped `priority`: do not sign this body's hash; use `L1TransactionBody`"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1ActionBody {
    /// The account that pays, and whose nonce the transaction uses.
    pub sender: [u8; 32],
    /// The sender's nonce this transaction expects.
    pub nonce: u64,
    /// The most the transaction pays per unit of gas, in base units.
    pub price: u128,
    /// The most of `price`, per unit of gas, that goes to the block's
    /// producer.
    pub priority: u128,
    /// What the transaction does.
    pub action: L1Action,
    /// 32 bytes the sender chooses, or none.
    pub metadata: Option<[u8; 32]>,
}

impl L1ActionBody {
    /// The first rule the body breaks: a priority above the price, then the
    /// rules of the module documentation.
    fn broken_rule(&self) -> Option<String> {
        if self.priority > self.price {
            return Some("a priority above the price".into());
        }
        action_broken_rule(&self.sender, &self.action)
    }

    /// Whether the body keeps the rules the module documentation lists, and
    /// has a priority that is at most the price.
    ///
    /// # Errors
    ///
    /// [`KmsError::SerializationError`](krusty_kms_common::KmsError::SerializationError)
    /// naming the first rule broken.
    pub fn check(&self) -> Result<()> {
        unbroken(self.broken_rule())
    }

    /// The body's encoding in the format of 4.3.0.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        Ok(write_body(
            &self.sender,
            self.nonce,
            &[self.price, self.priority],
            &self.action,
            self.metadata.as_ref(),
        ))
    }

    /// The body that `bytes` encode in the format of 4.3.0: all of them, in
    /// canonical form. Takes untrusted bytes.
    ///
    /// # Errors
    ///
    /// [`KmsError::DeserializationError`](krusty_kms_common::KmsError::DeserializationError)
    /// for bytes that are no body's encoding, or that encode a body that
    /// breaks a rule.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let body = Self::read(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(malformed("bytes after the body"));
        }
        Ok(body)
    }

    /// The body at the reader, held to the rules.
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        read_version(reader)?;
        let body = Self {
            sender: reader.array()?,
            nonce: reader.u64()?,
            price: reader.u128()?,
            priority: reader.u128()?,
            action: read_action(reader)?,
            metadata: reader.option("metadata", Reader::array)?,
        };
        match body.broken_rule() {
            None => Ok(body),
            Some(rule) => Err(malformed(rule)),
        }
    }

    /// The body's hash in the format of 4.3.0, on the network with the id
    /// `network`.
    ///
    /// Do not sign it. No node reads this body as what it says, and a node can
    /// read some such bytes as another body with this hash: see
    /// [`L1ActionBody`].
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn tx_hash(&self, network: u64) -> Result<[u8; 32]> {
        Ok(hash_of_encoding(network, &self.encode()?))
    }
}

/// A signed transaction in the format of Krusty 4.3.0, whose body has a
/// priority.
///
/// The network no longer reads this format. Use
/// [`L1SignedTransaction`](super::L1SignedTransaction), which has the same
/// rules on its lists. Do not sign the body's hash, for the reason
/// [`L1ActionBody`] gives.
#[deprecated(
    since = "4.4.0",
    note = "the network dropped `priority`: do not sign its body's hash; use `L1SignedTransaction`"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1Transaction {
    /// What the signers approved.
    pub body: L1ActionBody,
    /// The authorizations of the sender's keys.
    pub sender: Vec<Vec<u8>>,
    /// The authorizations of the keys of the sender's guardian.
    pub guardian: Vec<Vec<u8>>,
}

impl L1Transaction {
    /// The transaction's encoding in the format of 4.3.0, for the network
    /// with the id `network`.
    ///
    /// # Errors
    ///
    /// As [`L1SignedTransaction::encode`](super::L1SignedTransaction::encode),
    /// and as [`L1ActionBody::check`] for the body.
    pub fn encode(&self, network: u64) -> Result<Vec<u8>> {
        encode_signed(self.body.encode()?, network, &self.sender, &self.guardian)
    }

    /// The transaction that `bytes` encode in the format of 4.3.0, with
    /// authorizations that verify for the network with the id `network`.
    /// Takes untrusted bytes.
    ///
    /// # Errors
    ///
    /// As [`L1SignedTransaction::decode`](super::L1SignedTransaction::decode).
    pub fn decode(bytes: &[u8], network: u64) -> Result<Self> {
        let (body, (sender, guardian)) =
            decode_signed(bytes, L1ActionBody::read, |body| body.tx_hash(network))?;
        Ok(Self {
            body,
            sender,
            guardian,
        })
    }
}

#[cfg(test)]
mod tests;
