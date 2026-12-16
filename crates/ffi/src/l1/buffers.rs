//! The pointer and error contract shared by the L1 entry points.

use crate::error::*;
use krusty_kms_common::KmsError;
use std::panic::{catch_unwind, UnwindSafe};

#[repr(i32)]
pub(super) enum Failure {
    Null = KMS_ERR_NULL_POINTER,
    Invalid = KMS_ERR_INVALID_INPUT,
    Short = KMS_ERR_BUFFER_TOO_SMALL,
    Crypto = KMS_ERR_CRYPTO,
    Json = KMS_ERR_JSON,
}

impl From<KmsError> for Failure {
    fn from(error: KmsError) -> Self {
        match error {
            KmsError::CryptoError(_) => Self::Crypto,
            _ => Self::Invalid,
        }
    }
}

pub(super) type Result<T> = std::result::Result<T, Failure>;

pub(super) fn guard(call: impl FnOnce() -> Result<()> + UnwindSafe) -> i32 {
    match catch_unwind(call) {
        Ok(Ok(())) => KMS_OK,
        Ok(Err(failure)) => failure as i32,
        Err(_) => KMS_ERR_INTERNAL,
    }
}

/// # Safety
/// A non-null input within the cap must be readable, initialized and
/// immutable for the returned lifetime. The caller keeps the slice local to
/// this FFI call. All caps are protocol constants well below isize::MAX.
pub(super) unsafe fn bytes<'a>(ptr: *const u8, len: usize, cap: usize) -> Result<&'a [u8]> {
    if len > cap {
        return Err(Failure::Invalid);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Failure::Null);
    }
    // SAFETY: nonempty, non-null and bounded above. See caller's contract.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// Same requirements as [`bytes`].
pub(super) unsafe fn text<'a>(ptr: *const u8, len: usize, cap: usize) -> Result<&'a str> {
    // SAFETY: passed through without extending the input lifetime.
    std::str::from_utf8(unsafe { bytes(ptr, len, cap)? }).map_err(|_| Failure::Invalid)
}

/// # Safety
/// Same requirements as [`bytes`] for an input of exactly 32 bytes.
pub(super) unsafe fn fixed<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8; 32]> {
    if len != 32 {
        return Err(Failure::Invalid);
    }
    // SAFETY: exact size checked before reading the buffer.
    unsafe { bytes(ptr, len, 32)? }
        .try_into()
        .map_err(|_| Failure::Invalid)
}

/// Output pointers remain private to prevent accidentally constructing an
/// unchecked target. No slice is formed over uninitialized caller memory.
pub(super) struct Output {
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
}

impl Output {
    /// # Safety
    /// For this call, non-null output pointers must be writable, aligned and
    /// disjoint from all other buffers. `written` is mandatory.
    pub(super) unsafe fn new(out: *mut u8, capacity: usize, written: *mut usize) -> Result<Self> {
        if written.is_null() {
            return Err(Failure::Null);
        }
        // SAFETY: checked non-null, write-only pointer supplied by the caller.
        unsafe { written.write(0) };
        if out.is_null() && capacity != 0 {
            return Err(Failure::Null);
        }
        Ok(Self {
            out,
            capacity,
            written,
        })
    }

    /// Queries and short buffers commit only the required length. Generation
    /// errors and panics leave length zero and the output bytes untouched.
    pub(super) fn generate<B: AsRef<[u8]>>(
        self,
        len: usize,
        generate: impl FnOnce() -> Result<B>,
    ) -> Result<()> {
        if self.out.is_null() || self.capacity < len {
            // SAFETY: construction establishes exclusive access to written.
            unsafe { self.written.write(len) };
            return if self.out.is_null() {
                Ok(())
            } else {
                Err(Failure::Short)
            };
        }
        let result = generate()?;
        let bytes = result.as_ref();
        assert_eq!(bytes.len(), len);
        // SAFETY: the exact length fits, and the source is Rust-owned and
        // disjoint from both caller outputs by the constructor's contract.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.out, len);
            self.written.write(len);
        }
        Ok(())
    }

    pub(super) fn copy(self, bytes: &[u8]) -> Result<()> {
        self.generate(bytes.len(), || Ok(bytes))
    }
}
