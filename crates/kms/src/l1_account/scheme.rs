//! The schemes of Starknet L1, and which hash suite each one runs the SLH-DSA
//! engine with.

use super::blake2s_suite::L1Blake2s;
use super::sha2_suite::Sha2Suite;
use super::L1_PUBLIC_KEY_BYTES;
use crate::slh::{self, Node, Params, N, SEED_LEN};
use krusty_kms_common::{KmsError, Result};

/// A signature scheme of Starknet L1.
///
/// The network may add schemes, so a `match` on this type needs a wildcard
/// arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L1Scheme {
    /// SLH-DSA-SHA2-128s, tag 1.
    SlhDsaSha2_128s,
    /// SLH-BLAKE2s-128s, tag 2.
    SlhBlake2s128s,
    /// SLH-BLAKE2s-128f, tag 3.
    SlhBlake2s128f,
    /// SLH-DSA-SHA2-128f, tag 4.
    SlhDsaSha2_128f,
}

impl L1Scheme {
    /// Every scheme, in tag order.
    pub(super) const ALL: [Self; 4] = [
        Self::SlhDsaSha2_128s,
        Self::SlhBlake2s128s,
        Self::SlhBlake2s128f,
        Self::SlhDsaSha2_128f,
    ];

    /// The scheme a wire tag names.
    ///
    /// # Errors
    ///
    /// [`KmsError::InvalidDerivationPath`] for a tag no scheme has.
    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            1 => Ok(Self::SlhDsaSha2_128s),
            2 => Ok(Self::SlhBlake2s128s),
            3 => Ok(Self::SlhBlake2s128f),
            4 => Ok(Self::SlhDsaSha2_128f),
            _ => Err(KmsError::InvalidDerivationPath(format!(
                "unknown Starknet L1 scheme tag {tag}"
            ))),
        }
    }

    /// The one-byte tag that names the scheme on the wire.
    pub fn tag(self) -> u8 {
        match self {
            Self::SlhDsaSha2_128s => 1,
            Self::SlhBlake2s128s => 2,
            Self::SlhBlake2s128f => 3,
            Self::SlhDsaSha2_128f => 4,
        }
    }

    /// The scheme's display name, the one the network's reference
    /// implementation uses. The scheme's label in key derivation paths is
    /// not always this name.
    pub fn name(self) -> &'static str {
        match self {
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
            Self::SlhBlake2s128s => "SLH-BLAKE2s-128s",
            Self::SlhBlake2s128f => "SLH-BLAKE2s-128f",
            Self::SlhDsaSha2_128f => "SLH-DSA-SHA2-128f",
        }
    }

    /// The scheme's label in its SLIP-0021 key derivation paths. The BLAKE2s
    /// schemes are the network's own, and their labels say so. Another label
    /// gives other keys, so changing one is a breaking change.
    pub(super) fn derivation_label(self) -> &'static str {
        match self {
            Self::SlhBlake2s128s => "Starknet-SLH-BLAKE2s-128s",
            Self::SlhBlake2s128f => "Starknet-SLH-BLAKE2s-128f",
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => self.name(),
        }
    }

    /// Bytes of a signature.
    pub const fn signature_bytes(self) -> usize {
        self.params().signature_nodes() * N
    }

    /// Bytes of an authorization: tag, public key and signature.
    pub const fn authorization_bytes(self) -> usize {
        1 + L1_PUBLIC_KEY_BYTES + self.signature_bytes()
    }

    pub(super) const fn params(self) -> &'static Params {
        match self {
            Self::SlhDsaSha2_128s | Self::SlhBlake2s128s => &Params::S128,
            Self::SlhBlake2s128f | Self::SlhDsaSha2_128f => &Params::F128,
        }
    }

    /// The scheme's key pair from an SLH-DSA key generation seed. This is the
    /// one place a scheme is paired with its hash suite for a key: the key
    /// carries both from here on.
    pub(super) fn keygen(self, seed: &[u8; SEED_LEN]) -> Result<L1Key> {
        let key = match self {
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => {
                SuiteKey::Sha2(slh::SecretKey::from_seed(self.params(), seed)?)
            }
            Self::SlhBlake2s128s | Self::SlhBlake2s128f => {
                SuiteKey::Blake2s(slh::SecretKey::from_seed(self.params(), seed)?)
            }
        };
        Ok(L1Key { scheme: self, key })
    }

    /// Whether `sig` is the scheme's signature of `message` under
    /// `public_key`.
    pub(super) fn verify(
        self,
        public_key: &[u8; L1_PUBLIC_KEY_BYTES],
        message: &[u8],
        sig: &[Node],
    ) -> Result<bool> {
        let (pk_seed, pk_root) = public_key.split_at(N);
        let pk_seed: &Node = pk_seed.try_into().expect("half of a public key");
        let pk_root: &Node = pk_root.try_into().expect("half of a public key");
        let params = self.params();
        match self {
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => {
                slh::verify_internal::<Sha2Suite>(params, pk_seed, pk_root, message, sig)
            }
            Self::SlhBlake2s128s | Self::SlhBlake2s128f => {
                slh::verify_internal::<L1Blake2s>(params, pk_seed, pk_root, message, sig)
            }
        }
    }
}

/// A key pair of one scheme. It carries the scheme, and under it the hash
/// suite and parameter set, so nothing that uses a key names them again.
pub(super) struct L1Key {
    scheme: L1Scheme,
    key: SuiteKey,
}

enum SuiteKey {
    Sha2(slh::SecretKey<Sha2Suite>),
    Blake2s(slh::SecretKey<L1Blake2s>),
}

impl L1Key {
    pub(super) fn scheme(&self) -> L1Scheme {
        self.scheme
    }

    /// `PK.seed || PK.root`.
    pub(super) fn public_key(&self) -> [u8; L1_PUBLIC_KEY_BYTES] {
        let (pk_seed, pk_root) = match &self.key {
            SuiteKey::Sha2(key) => (key.pk_seed(), key.pk_root()),
            SuiteKey::Blake2s(key) => (key.pk_seed(), key.pk_root()),
        };
        let mut public_key = [0u8; L1_PUBLIC_KEY_BYTES];
        public_key[..N].copy_from_slice(pk_seed);
        public_key[N..].copy_from_slice(pk_root);
        public_key
    }

    /// The signature of `message`, under the suite the key was made with.
    pub(super) fn sign(&self, message: &[u8]) -> Result<Vec<Node>> {
        match &self.key {
            SuiteKey::Sha2(key) => key.sign(message),
            SuiteKey::Blake2s(key) => key.sign(message),
        }
    }
}
