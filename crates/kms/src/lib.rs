//! Deterministic key derivation, account descriptors, and Stark/Nostr signing.

#![forbid(unsafe_code)]
#![deny(clippy::disallowed_methods)]

pub mod account;
pub mod account_class;
pub mod bitcoin;
pub mod derivation;
pub mod discovery;
pub mod encryption;
pub mod eth_signer;
pub mod keystore;
pub mod l1_account;
pub mod l1_transaction;
pub mod mnemonic;
pub mod multisig;
pub mod nostr_application_data;
mod nostr_nip44;
pub mod nostr_signing;
pub mod pq_account;
pub mod pqb;
pub mod qsb_hors;
mod scrypt_wiping;
pub mod selector;
mod slh;
pub mod stark_signing;
pub mod strk20;
pub mod tx_hash;
pub mod typed_data;
mod zeroizing_hmac;

pub use account::{
    calculate_contract_address, derive_oz_account_address, encode_short_string, hash_elements,
};
pub use account_class::{
    deployment_classes, implementation_classes, inspect_deployment, known_account_classes,
    lookup_account_class, proxy_target_classes, AccountClass, AccountFamily, ArgentAccount,
    ArgentCairo0, ArgentConstructorLayout, BraavosAccount, ClassRole, ConstructorShape,
    DecodedArgentConstructor, DeploymentInspection, Derivability, KnownAccountClass,
    NotDerivableReason, OpenZeppelinAccount, OzAccountClassConfig, OzAccountClassSource,
    OzDeploymentDescriptor, SaltPolicy,
};
pub use bitcoin::{
    derive_bitcoin_p2wpkh_keypair, sign_bip322_simple, sign_bitcoin_psbt_inputs, Bip322Encoding,
    BitcoinP2wpkhKeyPair, BITCOIN_COIN_TYPE,
};
pub use derivation::{
    derive_argent_legacy_private_key, derive_argent_legacy_secret_key, derive_keypair,
    derive_keypair_with_coin_type, derive_nostr_keypair, derive_nostr_private_key,
    derive_nostr_secret_key, derive_private_key, derive_private_key_with_coin_type,
    derive_secret_key_with_coin_type, derive_stark_from_eth_key,
    derive_stark_secret_key_from_eth_key, grind_key, grind_secret_key, NostrKeyPair, TongoKeyPair,
    NOSTR_COIN_TYPE, STARKNET_COIN_TYPE, TONGO_COIN_TYPE,
};
pub use discovery::{
    derive_discovery_keypairs, generate_candidates, CandidateAccount, CandidateAccountWithSecrets,
    DerivationType, DerivedKeypair, DerivedKeypairWithSecrets, WalletType,
};
pub use encryption::{
    decrypt_private_key, decrypt_private_key_bounded, decrypt_with_key, encrypt_private_key,
    encrypt_with_key, EncryptedKey, EncryptedPayload,
};
pub use eth_signer::{EthCoordinate, EthSigner};
pub use keystore::{decrypt_ethers_keystore, decrypt_keystore, encrypt_keystore};
pub use l1_account::{
    l1_address, l1_authorize_tx, l1_authorize_tx_from_seed, l1_public_key, l1_public_key_from_seed,
    l1_verify_tx, L1Scheme,
};
pub use l1_transaction::{
    L1AccountPolicy, L1Action, L1Delay, L1LogicalKey, L1PublicKey, L1SignedTransaction,
    L1TransactionBody, L1Transfer, L1Triplet, L1_MAX_GUARDIAN_SIGNATURES, L1_MAX_LOGICAL_KEYS,
    L1_MAX_TRANSFERS, L1_MAX_TRIPLETS, L1_MAX_WATCHERS,
};
#[allow(deprecated)]
pub use l1_transaction::{L1ActionBody, L1Transaction};
pub use mnemonic::{generate_mnemonic, mnemonic_from_entropy, mnemonic_to_seed, validate_mnemonic};
pub use multisig::{OpenZeppelinMultisig, OzMultisigDeploymentDescriptor};
pub use nostr_application_data::{
    open_nostr_application_data, open_nostr_application_data_with_metadata, verify_nostr_event,
    wrap_nostr_application_data, wrap_nostr_application_data_at, NostrApplicationData,
    OpenedNostrApplicationData,
};
pub use nostr_signing::{
    nostr_public_key, sign_nostr_event_id, sign_nostr_message, NostrEventSignature, NostrSignature,
};
pub use pq_account::{
    pq_public_key, pq_public_key_from_seed, sign_pq_hash, sign_pq_hash_from_seed, verify_pq_hash,
    PqScheme,
};
pub use qsb_hors::{
    derive_qsb_commitments, qsb_reveal_digest, reveal_qsb_preimages, QsbCommitment, QsbCommitments,
    QsbPreimages, QsbRevealDigest, QsbRevealIndices, QsbVault,
};
pub use selector::selector_from_name;
pub use stark_signing::{
    is_stark_public_key, sign_stark_hash, sign_stark_hash_with_public_key, stark_public_key,
    validate_stark_private_key, verify_stark_signature, StarkSignature,
};
pub use strk20::{
    derive_scoped_strk20_secret_viewing_key, derive_scoped_strk20_viewing_key,
    derive_strk20_viewing_key, fold_strk20_secret_viewing_key, fold_strk20_viewing_key,
    strk20_viewing_key_message_hash, STRK20_VIEWING_KEY_DOMAIN,
};
pub use tx_hash::{
    compute_declare_v2_hash, compute_declare_v3_hash, compute_deploy_account_v1_hash,
    compute_deploy_account_v3_hash, compute_invoke_v1_hash, compute_invoke_v3_hash,
    compute_invoke_v3_hash_with_proof_facts, DaMode, ResourceBounds,
};
pub use typed_data::{compat::encode_typed_data_value, compute_typed_data_message_hash};
