//! Thread-safe opaque handle registry for `TongoAccount`.
//!
//! Every `TongoAccount` created through the FFI is stored here behind an
//! unguessable 128-bit capability. Callers interact with accounts exclusively
//! via that capability, which avoids passing Rust objects across the C ABI.

use std::collections::{hash_map::Entry, HashMap};
use std::sync::Mutex;

use krusty_kms_sdk::TongoAccount;

use crate::error::*;
use crate::types::KmsAccountHandle;

/// Global account registry.
static REGISTRY: Mutex<Option<HashMap<KmsAccountHandle, Box<TongoAccount>>>> = Mutex::new(None);

fn with_registry<F, R>(f: F) -> Result<R, i32>
where
    F: FnOnce(&mut HashMap<KmsAccountHandle, Box<TongoAccount>>) -> Result<R, i32>,
{
    // Recover from mutex poisoning instead of failing forever: the FFI layer
    // wraps every entry point in `catch_unwind`, so a single panic while the
    // lock was held would otherwise permanently poison the global registry
    // and turn every subsequent account call into `KMS_ERR_INTERNAL`. The
    // map's entries are independent accounts and `HashMap` stays structurally
    // valid across an unwound panic, so continuing is sound.
    let mut guard = REGISTRY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = guard.get_or_insert_with(HashMap::new);
    f(map)
}

fn random_handle() -> Result<KmsAccountHandle, i32> {
    let bytes = krusty_kms_crypto::try_random_bytes::<16>().map_err(|_| KMS_ERR_INTERNAL)?;
    let low = u64::from_le_bytes(bytes[..8].try_into().expect("fixed-size capability half"));
    let high = u64::from_le_bytes(bytes[8..].try_into().expect("fixed-size capability half"));
    Ok(KmsAccountHandle::from_parts(low, high))
}

fn insert_with<F>(account: TongoAccount, mut next_handle: F) -> Result<KmsAccountHandle, i32>
where
    F: FnMut() -> Result<KmsAccountHandle, i32>,
{
    with_registry(|map| loop {
        let handle = next_handle()?;
        if !handle.is_valid() {
            continue;
        }
        if let Entry::Vacant(entry) = map.entry(handle) {
            entry.insert(Box::new(account));
            return Ok(handle);
        }
    })
}

/// Insert a new account and return its unguessable capability.
pub fn insert(account: TongoAccount) -> Result<KmsAccountHandle, i32> {
    insert_with(account, random_handle)
}

/// Run a closure with an immutable reference to the account behind `handle`.
pub fn with<F, R>(handle: KmsAccountHandle, f: F) -> Result<R, i32>
where
    F: FnOnce(&TongoAccount) -> Result<R, i32>,
{
    with_registry(|map| {
        let account = map.get(&handle).ok_or(KMS_ERR_INVALID_HANDLE)?;
        f(account)
    })
}

/// Clone the account behind `handle` under a short registry lock.
///
/// Callers should use this before long-running proof generation so the global
/// registry mutex is not held for the duration of proving.
pub fn clone_account(handle: KmsAccountHandle) -> Result<TongoAccount, i32> {
    with_registry(|map| {
        let account = map.get(&handle).ok_or(KMS_ERR_INVALID_HANDLE)?;
        Ok(account.as_ref().clone())
    })
}

/// Run a closure with a mutable reference to the account behind `handle`.
pub fn with_mut<F, R>(handle: KmsAccountHandle, f: F) -> Result<R, i32>
where
    F: FnOnce(&mut TongoAccount) -> Result<R, i32>,
{
    with_registry(|map| {
        let account = map.get_mut(&handle).ok_or(KMS_ERR_INVALID_HANDLE)?;
        f(account)
    })
}

/// Remove an account from the registry and drop it.
pub fn remove(handle: KmsAccountHandle) -> Result<(), i32> {
    with_registry(|map| {
        map.remove(&handle).ok_or(KMS_ERR_INVALID_HANDLE)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use starknet_types_core::felt::Felt;

    fn test_account() -> TongoAccount {
        TongoAccount::from_private_key(Felt::from(42u64), Felt::from(123u64)).unwrap()
    }

    #[test]
    fn insert_and_with() {
        let h = insert(test_account()).unwrap();
        let bal = with(h, |acc| Ok(acc.balance())).unwrap();
        assert_eq!(bal, 0);
    }

    #[test]
    fn with_mut_updates() {
        let h = insert(test_account()).unwrap();
        with_mut(h, |acc| {
            acc.set_balance(999);
            Ok(())
        })
        .unwrap();
        let bal = with(h, |acc| Ok(acc.balance())).unwrap();
        assert_eq!(bal, 999);
    }

    #[test]
    fn remove_invalidates() {
        let h = insert(test_account()).unwrap();
        remove(h).unwrap();
        assert_eq!(with(h, |_| Ok(())), Err(KMS_ERR_INVALID_HANDLE));
    }

    #[test]
    fn forged_sequential_handle_cannot_access_account() {
        let live = insert(test_account()).unwrap();
        let forged = KmsAccountHandle::from_parts(1, 0);

        assert_eq!(with(forged, |_| Ok(())), Err(KMS_ERR_INVALID_HANDLE));
        assert!(matches!(clone_account(forged), Err(KMS_ERR_INVALID_HANDLE)));
        assert_eq!(
            with_mut(forged, |account| {
                account.set_balance(999);
                Ok(())
            }),
            Err(KMS_ERR_INVALID_HANDLE)
        );
        assert_eq!(remove(forged), Err(KMS_ERR_INVALID_HANDLE));
        assert_eq!(with(live, |account| Ok(account.balance())), Ok(0));

        remove(live).unwrap();
    }

    #[test]
    fn insertion_retries_invalid_and_colliding_capabilities() {
        let existing = insert(test_account()).unwrap();
        let replacement = KmsAccountHandle::from_parts(7, 8);
        let mut candidates = [KmsAccountHandle::default(), existing, replacement].into_iter();

        let inserted = insert_with(test_account(), || Ok(candidates.next().unwrap())).unwrap();
        assert_eq!(inserted, replacement);
        assert_eq!(with(existing, |account| Ok(account.balance())), Ok(0));
        assert_eq!(with(inserted, |account| Ok(account.balance())), Ok(0));

        remove(existing).unwrap();
        remove(inserted).unwrap();
    }
}
