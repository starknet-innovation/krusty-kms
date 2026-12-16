//! BLAKE2s-256 on a core and block buffer that wipe on drop.
//!
//! The `blake2` crate's `zeroize` feature covers `Blake2sVarCore` and its
//! buffer; the `Blake2s256` wrapper does not promise it, so every hash over a
//! secret goes through [`blake2s_from`].

use blake2::digest::block_api::{Buffer, UpdateCore, VariableOutputCore};
use blake2::digest::Output;
use blake2::Blake2sVarCore;
use krusty_kms_common::{KmsError, Result};
use zeroize::{Zeroize, Zeroizing};

/// BLAKE2s-256 output size.
pub(crate) const DIGEST_LEN: usize = 32;

/// A fresh BLAKE2s-256 core.
pub(crate) fn new_core() -> Result<Blake2sVarCore> {
    <Blake2sVarCore as VariableOutputCore>::new(DIGEST_LEN)
        .map_err(|_| KmsError::CryptoError("BLAKE2s output size".to_string()))
}

/// `BLAKE2s(prefix-state || parts...)` on the core and its buffer, which both
/// wipe on drop. The digest is returned wiped-on-drop as well.
pub(crate) fn blake2s_from<'a>(
    mut core: Blake2sVarCore,
    parts: impl IntoIterator<Item = &'a [u8]>,
) -> Zeroizing<[u8; DIGEST_LEN]> {
    let mut buffer = Buffer::<Blake2sVarCore>::default();
    for part in parts {
        buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
    }
    let mut digest = Output::<Blake2sVarCore>::default();
    core.finalize_variable_core(&mut buffer, &mut digest);
    let mut out = Zeroizing::new([0u8; DIGEST_LEN]);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    out
}
