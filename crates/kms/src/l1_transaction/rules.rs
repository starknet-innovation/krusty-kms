//! Checks that require trusted network parameters and live account state.

use super::codec::invalid;
use super::definition::MAX_DELAY_SECONDS;
use super::signed::authorization_key;
use super::{
    L1AccountDefinition, L1Action, L1ActionBody, L1RecoveryDelay, L1SignerSet, L1Transaction,
};
use crate::L1Scheme;
use krusty_kms_common::Result;

const MAX_ALLOWED_WATCHTOWERS: usize = 64;

/// Network parameters that affect authorization and account configuration.
/// Supply these from a trusted network profile, independently of the transaction.
/// The node still checks balances, fees, nonces, active alerts and pending changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L1NetworkRules {
    /// Expected network identifier.
    pub network: u64,
    /// Only signature scheme accepted by this network.
    pub scheme: L1Scheme,
    /// Shortest transfer delay for a guarded account, in seconds.
    pub min_transfer_seconds: u64,
    /// Longest transfer delay, in seconds.
    pub max_transfer_seconds: u64,
    /// Longest owner delay, in seconds.
    pub max_owner_seconds: u64,
    /// Longest recovery delay, in seconds.
    pub max_recovery_seconds: u64,
    /// Highest priority per gas for a definition change.
    pub max_config_change_tip: u128,
    /// Highest priority per gas for an alert.
    pub max_alert_tip: u128,
    /// Number of entries in the network's alert delay table, 0 to 3.
    pub alert_steps: u8,
    /// At most 64 distinct addresses in strictly increasing order.
    pub watchtowers: Vec<[u8; 32]>,
}

impl L1NetworkRules {
    /// Check a definition for the account at `address`.
    ///
    /// # Errors
    ///
    /// Inconsistent network parameters, forbidden delays, a self-reference
    /// or a watchtower absent from this network's list.
    pub fn check_definition(
        &self,
        address: [u8; 32],
        definition: &L1AccountDefinition,
    ) -> Result<()> {
        if self.min_transfer_seconds == 0
            || self.min_transfer_seconds > self.max_transfer_seconds
            || self.max_transfer_seconds > self.max_owner_seconds
            || self.max_owner_seconds > self.max_recovery_seconds
            || self.max_recovery_seconds > MAX_DELAY_SECONDS
        {
            return Err(invalid("invalid network delay bounds"));
        }
        if self.alert_steps > super::L1_MAX_ALERT_LEVEL {
            return Err(invalid("invalid network alert table size"));
        }
        if self.watchtowers.len() > MAX_ALLOWED_WATCHTOWERS
            || !self.watchtowers.is_sorted_by(|a, b| a < b)
        {
            return Err(invalid("invalid network watchtower list"));
        }
        definition.check_address(address)?;
        let transfer = definition.transfer_delay_seconds();
        if (definition.guardian().is_some() && transfer < self.min_transfer_seconds)
            || transfer > self.max_transfer_seconds
            || definition.owner_delay_seconds() > self.max_owner_seconds
            || matches!(definition.recovery_delay(), L1RecoveryDelay::After(s) if s > self.max_recovery_seconds)
        {
            return Err(invalid("delays outside network bounds"));
        }
        if definition
            .watchtowers()
            .iter()
            .any(|w| self.watchtowers.binary_search(w).is_err())
        {
            return Err(invalid("watchtower absent from network list"));
        }
        Ok(())
    }

    /// Check the expected sender, active signing policy and resulting configuration
    /// before signing. Pass `None` only for a first-use declaration. For an account
    /// with no stored definition use [`L1AccountDefinition::initial`].
    ///
    /// # Errors
    ///
    /// Mismatched state or network, invalid action, configuration, roles or tip.
    pub fn check_body(
        &self,
        body: &L1ActionBody,
        sender: [u8; 32],
        current: Option<&L1AccountDefinition>,
    ) -> Result<()> {
        self.checked_definition(body, sender, current).map(|_| ())
    }

    fn checked_definition<'a>(
        &self,
        body: &'a L1ActionBody,
        sender: [u8; 32],
        current: Option<&'a L1AccountDefinition>,
    ) -> Result<&'a L1AccountDefinition> {
        if body.network != self.network || body.sender != sender {
            return Err(invalid("unexpected network or sender"));
        }
        body.check()?;
        let definition = match (&body.declaration, current) {
            (Some(declaration), None) => &declaration.definition,
            (None, Some(active)) => active,
            _ => return Err(invalid("expected either declaration or current definition")),
        };
        self.check_definition(sender, definition)?;
        definition.check_roles(body)?;
        match &body.action {
            L1Action::ChangeDefinition(change) => {
                if body.priority > self.max_config_change_tip {
                    return Err(invalid("configuration tip above cap"));
                }
                self.check_definition(sender, &definition.with_change(change)?)?;
            }
            L1Action::Alert(level) => {
                if !(1..=self.alert_steps).contains(level) {
                    return Err(invalid("alert level has no network delay"));
                }
                if body.priority > self.max_alert_tip
                    || self.watchtowers.binary_search(&sender).is_err()
                {
                    return Err(invalid("alert tip above cap or sender is not a watchtower"));
                }
            }
            L1Action::Transfers(_) => {}
        }
        Ok(definition)
    }

    /// Check the body, signer identities, scheme, thresholds and signatures.
    /// Supply the guardian's trusted address and active definition exactly
    /// when the guardian signs. Resolve both definitions at the same block.
    ///
    /// # Errors
    ///
    /// As [`Self::check_body`], or a wrong key, scheme, role or signature.
    pub fn verify_transaction(
        &self,
        tx: &L1Transaction,
        sender: [u8; 32],
        current: Option<&L1AccountDefinition>,
        guardian: Option<([u8; 32], &L1AccountDefinition)>,
    ) -> Result<()> {
        let definition = self.checked_definition(&tx.body, sender, current)?;
        if let Some(owner) = &tx.owner {
            self.check_key(owner, definition)?;
        }
        match (tx.guardian.as_deref(), guardian) {
            (None, None) => {}
            (Some(auth), Some((address, active))) if definition.guardian() == Some(address) => {
                self.check_definition(address, active)?;
                self.check_key(auth, active)?;
            }
            _ => return Err(invalid("guardian state does not match authorization")),
        }
        tx.verify(&tx.body.tx_hash()?)
    }

    fn check_key(&self, auth: &[u8], active: &L1AccountDefinition) -> Result<()> {
        let (scheme, key) = authorization_key(auth)?;
        if scheme != self.scheme || active.threshold() != 1 || !active.key_hashes().contains(&key) {
            return Err(invalid("authorization does not meet account policy"));
        }
        Ok(())
    }
}

impl L1AccountDefinition {
    pub(super) fn check_address(&self, address: [u8; 32]) -> Result<()> {
        if self.guardian() == Some(address) || self.watchtowers().contains(&address) {
            return Err(invalid("account names itself as guardian or watchtower"));
        }
        Ok(())
    }

    pub(super) fn check_roles(&self, body: &L1ActionBody) -> Result<()> {
        let set = body.signer_set;
        if set != L1SignerSet::Guardian && self.threshold() > 1 {
            return Err(invalid("one owner signature cannot meet the threshold"));
        }
        if self.guardian().is_none() && set != L1SignerSet::Owner {
            return Err(invalid("account has no guardian"));
        }
        if self.guardian().is_some()
            && matches!(body.action, L1Action::Transfers(_))
            && set != L1SignerSet::Both
        {
            return Err(invalid("guarded transfer needs both signatures"));
        }
        if set == L1SignerSet::Guardian && self.recovery_delay() == L1RecoveryDelay::Never {
            return Err(invalid("guardian recovery disabled"));
        }
        Ok(())
    }
}
