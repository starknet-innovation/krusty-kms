//! An account's policy: its keys, who signs each action, its guardian and
//! its watchers. A policy change carries a whole one.

use super::codec::{malformed, over_cap, write_list, write_option, Reader};
use super::triplet::{L1Delay, L1Triplet};
use super::{
    L1_DEFAULT_DELAYED_FEE_CAP, L1_HASH_BYTES, L1_MAX_GUARDIAN_SIGNATURES, L1_MAX_LOGICAL_KEYS,
    L1_MAX_TRIPLETS, L1_MAX_WATCHERS,
};
use crate::l1_account::{L1Scheme, L1_PUBLIC_KEY_BYTES};
use krusty_kms_common::Result;

/// A public key and the scheme it is a key of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1PublicKey {
    /// The key's scheme.
    pub scheme: L1Scheme,
    /// The key, as [`l1_public_key`](crate::l1_public_key) gives it.
    pub bytes: [u8; L1_PUBLIC_KEY_BYTES],
}

impl L1PublicKey {
    /// What keys are ordered by: the scheme's tag, then the key's bytes.
    fn rank(&self) -> (u8, [u8; L1_PUBLIC_KEY_BYTES]) {
        (self.scheme.tag(), self.bytes)
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.scheme.tag());
        out.extend_from_slice(&self.bytes);
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let tag = reader.u8()?;
        Ok(Self {
            scheme: L1Scheme::from_tag(tag).map_err(|_| malformed(format!("scheme tag {tag}")))?,
            bytes: reader.array()?,
        })
    }
}

/// Whether the scheme hashes with SHA-256; the others hash with BLAKE2s.
fn hashes_with_sha2(scheme: L1Scheme) -> bool {
    match scheme {
        L1Scheme::SlhDsaSha2_128s | L1Scheme::SlhDsaSha2_128f => true,
        L1Scheme::SlhBlake2s128s | L1Scheme::SlhBlake2s128f => false,
    }
}

/// One signer of an account: one public key, or two of schemes that hash
/// differently, in the order the network tries them. The network takes a
/// signature from the first whose scheme it does not flag as unsafe or, if it
/// flags both, from the first, and from no other. A node lists the schemes it
/// flags as `unsafe_schemes` in `spq_getNetwork`. The two count once toward a
/// threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1LogicalKey {
    /// The key the network tries first. A policy's keys are ordered by it.
    pub first: L1PublicKey,
    /// The key the network falls back to, if there is one.
    pub second: Option<L1PublicKey>,
}

impl L1LogicalKey {
    fn slots(&self) -> impl Iterator<Item = &L1PublicKey> {
        core::iter::once(&self.first).chain(self.second.as_ref())
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(if self.second.is_some() { 2 } else { 1 });
        for slot in self.slots() {
            slot.write(out);
        }
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let count = reader.u8()?;
        if !(1..=2).contains(&count) {
            return Err(malformed(format!("a key of {count} public keys")));
        }
        Ok(Self {
            first: L1PublicKey::read(reader)?,
            second: (count == 2)
                .then(|| L1PublicKey::read(reader))
                .transpose()?,
        })
    }
}

/// A whole account policy, as a policy change proposes it. It replaces the
/// one in force: nothing is kept from the earlier policy.
///
/// [`L1TransactionBody::check`](super::L1TransactionBody::check) holds it to
/// the rules the module documentation lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1AccountPolicy {
    /// The account's keys: at least one and at most
    /// [`L1_MAX_LOGICAL_KEYS`], in increasing order of their first public
    /// key, and no public key twice.
    pub keys: Vec<L1LogicalKey>,
    /// The ways to authorize a transfer: at least one and at most
    /// [`L1_MAX_TRIPLETS`], none twice, none waiting more than a week. A
    /// transfer names one by its position.
    pub transfer_triplets: Vec<L1Triplet>,
    /// The ways to authorize the next policy change, under the same rules
    /// but with any delay.
    pub change_config_triplets: Vec<L1Triplet>,
    /// The address of the account's guardian, if it has one. It is not the
    /// account itself.
    pub guardian: Option<[u8; L1_HASH_BYTES]>,
    /// The addresses of the watchers whose alerts lengthen the account's
    /// delays: at most [`L1_MAX_WATCHERS`], in increasing order.
    pub watchers: Vec<[u8; L1_HASH_BYTES]>,
    /// How many of the account's keys sign when it acts as another
    /// account's guardian: one to the number of keys, and at most
    /// [`L1_MAX_GUARDIAN_SIGNATURES`]. `None` means it does not.
    pub threshold_as_guardian: Option<u8>,
    /// How many of the account's keys sign an alert: one to the number of
    /// keys, with no separate cap. `None` means the account sends none.
    pub threshold_as_watcher: Option<u8>,
    /// The most, in base units, that the account's waiting transfers may
    /// have paid in fees together. The network refuses a transfer that would
    /// wait and pass it, so a stolen key that can only send transfers that
    /// wait cannot burn the balance in fees. Above zero if a transfer
    /// triplet waits or the policy names a watcher.
    /// [`L1_DEFAULT_DELAYED_FEE_CAP`](super::L1_DEFAULT_DELAYED_FEE_CAP) is
    /// the value for an owner who chose none.
    pub delayed_fee_cap: u128,
}

impl L1AccountPolicy {
    /// The policy of one key: it signs alone, with no wait, no guardian and
    /// no watcher. An account that has set no policy behaves as this one of
    /// its first key. It has the default fee cap, which bounds nothing while
    /// no transfer waits.
    pub fn single_key(key: L1PublicKey) -> Self {
        Self {
            keys: vec![L1LogicalKey {
                first: key,
                second: None,
            }],
            transfer_triplets: vec![L1Triplet::INITIAL],
            change_config_triplets: vec![L1Triplet::INITIAL],
            guardian: None,
            watchers: Vec::new(),
            threshold_as_guardian: Some(1),
            threshold_as_watcher: None,
            delayed_fee_cap: L1_DEFAULT_DELAYED_FEE_CAP,
        }
    }

    /// The first rule the policy breaks as `sender`'s.
    pub(super) fn broken_rule(&self, sender: &[u8; L1_HASH_BYTES]) -> Option<String> {
        self.broken_key_rule()
            .or_else(|| self.broken_triplet_rule("transfer", &self.transfer_triplets))
            .or_else(|| self.broken_triplet_rule("policy change", &self.change_config_triplets))
            .or_else(|| self.broken_role_rule(sender))
            .or_else(|| self.broken_fee_cap_rule())
    }

    fn broken_key_rule(&self) -> Option<String> {
        let keys = &self.keys;
        if keys.is_empty() {
            return Some("a policy with no key".into());
        }
        if let Some(rule) = over_cap(keys.len(), "keys", L1_MAX_LOGICAL_KEYS) {
            return Some(rule);
        }
        let same_hash = |key: &L1LogicalKey| {
            key.second.is_some_and(|second| {
                hashes_with_sha2(key.first.scheme) == hashes_with_sha2(second.scheme)
            })
        };
        if keys.iter().any(same_hash) {
            return Some("a key whose two public keys hash with the same function".into());
        }
        if !keys
            .windows(2)
            .all(|pair| pair[0].first.rank() < pair[1].first.rank())
        {
            return Some("keys that are not in increasing order of their first public key".into());
        }
        let mut slots: Vec<_> = keys
            .iter()
            .flat_map(L1LogicalKey::slots)
            .map(L1PublicKey::rank)
            .collect();
        slots.sort_unstable();
        slots
            .windows(2)
            .any(|pair| pair[0] == pair[1])
            .then(|| "a public key that is in the policy twice".into())
    }

    fn broken_triplet_rule(&self, action: &str, rows: &[L1Triplet]) -> Option<String> {
        if rows.is_empty() {
            return Some(format!("a policy with no {action} triplet"));
        }
        if let Some(rule) = over_cap(rows.len(), &format!("{action} triplets"), L1_MAX_TRIPLETS) {
            return Some(rule);
        }
        for (index, row) in rows.iter().enumerate() {
            if !row.guardian_required && row.owner_threshold == 0 {
                return Some(format!("a {action} triplet that no one signs"));
            }
            if rows[..index].contains(row) {
                return Some(format!("a {action} triplet that is listed twice"));
            }
            if usize::from(row.owner_threshold) > self.keys.len() {
                return Some(format!(
                    "a {action} triplet of {} owners, above the policy's {} keys",
                    row.owner_threshold,
                    self.keys.len()
                ));
            }
            if row.guardian_required && self.guardian.is_none() {
                return Some(format!(
                    "a {action} triplet that asks for a guardian the policy does not name"
                ));
            }
        }
        None
    }

    fn broken_role_rule(&self, sender: &[u8; L1_HASH_BYTES]) -> Option<String> {
        if self
            .transfer_triplets
            .iter()
            .any(|row| !row.delay.is_transfer_delay())
        {
            return Some("a transfer triplet that waits more than a week".into());
        }
        if let Some(rule) = over_cap(self.watchers.len(), "watchers", L1_MAX_WATCHERS) {
            return Some(rule);
        }
        if !self.watchers.windows(2).all(|pair| pair[0] < pair[1]) {
            return Some("watchers that are not in increasing order".into());
        }
        if let Some(threshold) = self.threshold_as_guardian {
            if usize::from(threshold) > L1_MAX_GUARDIAN_SIGNATURES {
                return Some(format!(
                    "a guardian threshold of {threshold}, above the {L1_MAX_GUARDIAN_SIGNATURES} a guardian signs with"
                ));
            }
        }
        let thresholds = [self.threshold_as_guardian, self.threshold_as_watcher];
        if let Some(threshold) = thresholds
            .into_iter()
            .flatten()
            .find(|&threshold| threshold == 0 || usize::from(threshold) > self.keys.len())
        {
            return Some(format!(
                "a role threshold of {threshold}, outside 1 to the policy's {} keys",
                self.keys.len()
            ));
        }
        (self.guardian.as_ref() == Some(sender))
            .then(|| "an account that is its own guardian".into())
    }

    /// A cap of zero would refuse every transfer that waits, by its triplet
    /// or by a watcher's alert.
    fn broken_fee_cap_rule(&self) -> Option<String> {
        let a_transfer_can_wait = !self.watchers.is_empty()
            || self
                .transfer_triplets
                .iter()
                .any(|row| row.delay != L1Delay::Zero);
        (self.delayed_fee_cap == 0 && a_transfer_can_wait)
            .then(|| "a delayed fee cap of zero in a policy that can make a transfer wait".into())
    }

    /// Appends the encoding. The caller has checked the caps.
    pub(super) fn write(&self, out: &mut Vec<u8>) {
        let address = |out: &mut Vec<u8>, address: &[u8; L1_HASH_BYTES]| {
            out.extend_from_slice(address);
        };
        let threshold = |out: &mut Vec<u8>, threshold: &u8| out.push(*threshold);
        write_list(out, &self.keys, |out, key| key.write(out));
        write_list(out, &self.transfer_triplets, |out, row| row.write(out));
        write_list(out, &self.change_config_triplets, |out, row| row.write(out));
        write_option(out, self.guardian.as_ref(), address);
        write_list(out, &self.watchers, address);
        write_option(out, self.threshold_as_guardian.as_ref(), threshold);
        write_option(out, self.threshold_as_watcher.as_ref(), threshold);
        out.extend_from_slice(&self.delayed_fee_cap.to_le_bytes());
    }

    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            keys: reader.list("keys", L1_MAX_LOGICAL_KEYS, L1LogicalKey::read)?,
            transfer_triplets: reader.list(
                "transfer triplets",
                L1_MAX_TRIPLETS,
                L1Triplet::read,
            )?,
            change_config_triplets: reader.list(
                "policy change triplets",
                L1_MAX_TRIPLETS,
                L1Triplet::read,
            )?,
            guardian: reader.option("guardian", Reader::array)?,
            watchers: reader.list("watchers", L1_MAX_WATCHERS, Reader::array)?,
            threshold_as_guardian: reader.option("threshold as guardian", Reader::u8)?,
            threshold_as_watcher: reader.option("threshold as watcher", Reader::u8)?,
            delayed_fee_cap: reader.u128()?,
        })
    }
}
