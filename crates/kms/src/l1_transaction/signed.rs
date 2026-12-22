//! A transaction as a node takes it: a body with the authorizations of those
//! who sign it.

use super::codec::{malformed, over_cap, write_list, Reader};
use super::{
    hash_of_encoding, unbroken, L1TransactionBody, L1_MAX_GUARDIAN_SIGNATURES, L1_MAX_LOGICAL_KEYS,
};
use crate::l1_account::{l1_verify_tx, L1Scheme, L1_PUBLIC_KEY_BYTES};
use krusty_kms_common::{KmsError, Result};

/// Bytes of an authorization that order it in its list: the scheme tag, then
/// the public key.
const KEY_BYTES: usize = 1 + L1_PUBLIC_KEY_BYTES;

/// A signed Starknet L1 transaction: what a node's `spq_submitTransaction`
/// takes, once encoded.
///
/// ```text
/// body || count || count * authorization     (sender)
///      || count || count * authorization     (guardian)
/// ```
///
/// An authorization is what [`l1_authorize_tx`](crate::l1_authorize_tx)
/// returns for the body's [`tx_hash`](L1TransactionBody::tx_hash) on the
/// network the transaction is sent to.
///
/// [`Self::encode`] and [`Self::decode`] hold a transaction to the same
/// rules, those a node applies without reading state:
///
/// - the body keeps the rules of [`L1TransactionBody`];
/// - the sender's list holds at most [`L1_MAX_LOGICAL_KEYS`] authorizations
///   and the guardian's at most [`L1_MAX_GUARDIAN_SIGNATURES`], each a
///   scheme tag, a public key and a signature of the scheme's length;
/// - in each list the public keys strictly increase, compared as the tag
///   then the key, so none signs twice in a role. A key may sign once in
///   each;
/// - each authorization verifies on the body's hash for the network given.
///
/// That says the keys in the authorizations signed this body for this
/// network. It does not say they are the sender's or the guardian's keys, nor
/// that there are as many as the triplet asks for: the policies in the
/// network's state say that. A transaction with no authorization encodes,
/// and no policy accepts it. A node also refuses an authorization whose
/// scheme its network has not enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1SignedTransaction {
    /// What the signers approved.
    pub body: L1TransactionBody,
    /// The authorizations of the sender's keys: its owners, or for an alert
    /// its keys as a watcher.
    pub sender: Vec<Vec<u8>>,
    /// The authorizations of the keys of the sender's guardian, when the
    /// triplet asks for the guardian. An alert has none.
    pub guardian: Vec<Vec<u8>>,
}

/// The sender's list of authorizations, then the guardian's.
type Lists = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// The scheme of an authorization of the right length for its tag.
fn scheme_of(authorization: &[u8]) -> Option<L1Scheme> {
    let scheme = L1Scheme::from_tag(*authorization.first()?).ok()?;
    (authorization.len() == scheme.authorization_bytes()).then_some(scheme)
}

/// The first rule that a role's list of authorizations breaks, before any
/// signature is verified.
fn list_broken_rule(role: &str, list: &[Vec<u8>], cap: usize) -> Option<String> {
    if let Some(rule) = over_cap(list.len(), &format!("{role} authorizations"), cap) {
        return Some(rule);
    }
    if list.iter().any(|entry| scheme_of(entry).is_none()) {
        return Some(format!(
            "a {role} authorization that is not a known scheme's tag, key and signature"
        ));
    }
    list.windows(2)
        .any(|pair| pair[0][..KEY_BYTES] >= pair[1][..KEY_BYTES])
        .then(|| format!("{role} authorizations whose public keys do not strictly increase"))
}

/// The first rule the two lists break, before any signature is verified.
fn lists_broken_rule(sender: &[Vec<u8>], guardian: &[Vec<u8>]) -> Option<String> {
    list_broken_rule("sender", sender, L1_MAX_LOGICAL_KEYS)
        .or_else(|| list_broken_rule("guardian", guardian, L1_MAX_GUARDIAN_SIGNATURES))
}

/// Whether each authorization verifies on `tx_hash`, the body's hash.
fn verify_signatures(tx_hash: &[u8; 32], sender: &[Vec<u8>], guardian: &[Vec<u8>]) -> Result<()> {
    for authorization in sender.iter().chain(guardian) {
        if !l1_verify_tx(authorization, tx_hash)? {
            return Err(KmsError::CryptoError(
                "Starknet L1 transaction: an authorization does not verify on the body's hash"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

/// The encoding of a transaction for `network`: `body`, the encoding of its
/// body, then the two lists, held to their rules and verified.
pub(super) fn encode_signed(
    body: Vec<u8>,
    network: u64,
    sender: &[Vec<u8>],
    guardian: &[Vec<u8>],
) -> Result<Vec<u8>> {
    unbroken(lists_broken_rule(sender, guardian))?;
    verify_signatures(&hash_of_encoding(network, &body), sender, guardian)?;
    let mut out = body;
    for list in [sender, guardian] {
        write_list(&mut out, list, |out, authorization| {
            out.extend_from_slice(authorization);
        });
    }
    Ok(out)
}

/// The sender's list and the guardian's, the rest of the bytes at the
/// reader, held to their rules. No signature is verified.
fn read_lists(reader: &mut Reader<'_>) -> Result<Lists> {
    let sender = read_authorizations(reader, "sender authorizations", L1_MAX_LOGICAL_KEYS)?;
    let guardian = read_authorizations(
        reader,
        "guardian authorizations",
        L1_MAX_GUARDIAN_SIGNATURES,
    )?;
    if reader.remaining() != 0 {
        return Err(malformed("bytes after the transaction"));
    }
    match lists_broken_rule(&sender, &guardian) {
        None => Ok((sender, guardian)),
        Some(rule) => Err(malformed(rule)),
    }
}

/// The body that `read_body` reads from `bytes`, then the two lists, each
/// authorization verified on the hash that `tx_hash` gives the body.
pub(super) fn decode_signed<B>(
    bytes: &[u8],
    read_body: impl FnOnce(&mut Reader<'_>) -> Result<B>,
    tx_hash: impl FnOnce(&B) -> Result<[u8; 32]>,
) -> Result<(B, Lists)> {
    let mut reader = Reader::new(bytes);
    let body = read_body(&mut reader)?;
    let lists = read_lists(&mut reader)?;
    verify_signatures(&tx_hash(&body)?, &lists.0, &lists.1)?;
    Ok((body, lists))
}

impl L1SignedTransaction {
    /// The transaction's canonical encoding, for the network with the id
    /// `network`. The id is not in the bytes: it is what the authorizations
    /// are verified against.
    ///
    /// # Errors
    ///
    /// As [`L1TransactionBody::check`] for the body.
    /// [`KmsError::SerializationError`] if a list breaks a rule of
    /// [`L1SignedTransaction`]. [`KmsError::CryptoError`] if an authorization
    /// does not verify on the body's hash for `network`.
    pub fn encode(&self, network: u64) -> Result<Vec<u8>> {
        encode_signed(self.body.encode()?, network, &self.sender, &self.guardian)
    }

    /// The transaction that `bytes` encode: all of them, in canonical form,
    /// with authorizations that verify for the network with the id
    /// `network`. Takes untrusted bytes. Every signature is verified, up to
    /// eighteen of them at a few thousand hash calls each, after the
    /// bytes are found well-formed.
    ///
    /// # Errors
    ///
    /// [`KmsError::DeserializationError`] for bytes that are no
    /// transaction's encoding: malformed, of a body or a list that breaks a
    /// rule, or with an authorization of a scheme this build does not know.
    /// [`KmsError::CryptoError`] if an authorization does not verify on the
    /// body's hash for `network`.
    pub fn decode(bytes: &[u8], network: u64) -> Result<Self> {
        let (body, (sender, guardian)) =
            decode_signed(bytes, L1TransactionBody::read, |body| body.tx_hash(network))?;
        Ok(Self {
            body,
            sender,
            guardian,
        })
    }
}

/// A list of authorizations. An authorization's first byte fixes its length.
fn read_authorizations(reader: &mut Reader<'_>, what: &str, cap: usize) -> Result<Vec<Vec<u8>>> {
    reader.list(what, cap, |reader| {
        let tag = reader.u8()?;
        let scheme = L1Scheme::from_tag(tag)
            .map_err(|_| malformed(format!("authorization scheme tag {tag}")))?;
        let rest = reader.bytes(scheme.authorization_bytes() - 1)?;
        let mut authorization = Vec::with_capacity(1 + rest.len());
        authorization.push(tag);
        authorization.extend_from_slice(rest);
        Ok(authorization)
    })
}

#[cfg(test)]
mod tests;
