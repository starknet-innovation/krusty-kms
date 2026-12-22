use super::*;
use sha2::{Digest as _, Sha256};
use std::ffi::CString;
use std::ptr::{null, null_mut};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const VECTORS: &str = include_str!("../../../kms/tests/fixtures/l1_account_mnemonic_vectors.json");
const HASH: [u8; 32] = [7; 32];

fn bytes32(value: &serde_json::Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn authorization_len(tag: u8) -> usize {
    let mut len = 0usize;
    assert_eq!(unsafe { kms_l1_authorization_len(tag, &mut len) }, KMS_OK);
    len
}

fn authorize(tag: u8, index: u32, passphrase: *const c_char, hash: &[u8; 32]) -> Vec<u8> {
    let mnemonic = CString::new(MNEMONIC).unwrap();
    let mut needed = 0usize;
    let rc = unsafe { kms_l1_authorization_len(tag, &mut needed) };
    assert_eq!(rc, KMS_OK);
    let mut out = vec![0u8; needed];
    let mut written = 0usize;
    let rc = unsafe {
        kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            tag,
            index,
            passphrase,
            hash.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    assert_eq!((rc, written), (KMS_OK, needed));
    out
}

fn verify(authorization: &[u8], hash: &[u8; 32]) -> (i32, u8) {
    let mut valid = 9u8;
    let rc = unsafe {
        kms_l1_verify_tx(
            authorization.as_ptr(),
            authorization.len(),
            hash.as_ptr(),
            &mut valid,
        )
    };
    (rc, valid)
}

/// Every recorded vector, byte for byte: the C ABI derives and signs exactly
/// as `krusty_kms` did, under each of the four schemes.
#[test]
fn l1_keys_addresses_and_authorizations_match_the_kms_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 8);
    let mnemonic = CString::new(MNEMONIC).unwrap();
    for vector in vectors {
        let tag = vector["tag"].as_u64().unwrap() as u8;
        let index = vector["account_index"].as_u64().unwrap() as u32;
        let passphrase = CString::new(vector["passphrase"].as_str().unwrap()).unwrap();
        let hash = bytes32(&vector["tx_hash"]);
        let mut key = [0u8; 32];
        let rc = unsafe {
            kms_l1_public_key(
                mnemonic.as_ptr(),
                tag,
                index,
                passphrase.as_ptr(),
                key.as_mut_ptr(),
            )
        };
        assert_eq!(rc, KMS_OK);
        assert_eq!(key, bytes32(&vector["public_key"]), "tag {tag}");
        let mut address = [0u8; 32];
        let rc = unsafe { kms_l1_address(tag, key.as_ptr(), address.as_mut_ptr()) };
        assert_eq!(rc, KMS_OK);
        assert_eq!(address, bytes32(&vector["address"]), "tag {tag}");
        let authorization = authorize(tag, index, passphrase.as_ptr(), &hash);
        let digest = hex::encode(Sha256::digest(&authorization));
        assert_eq!(
            digest,
            vector["authorization_sha256"].as_str().unwrap(),
            "tag {tag}"
        );
        assert_eq!(verify(&authorization, &hash), (KMS_OK, 1));
    }
}

/// A NULL passphrase is an empty one, and sizing a buffer signs nothing.
#[test]
fn l1_authorize_sizes_without_signing_and_reads_null_as_no_passphrase() {
    let mnemonic = CString::new(MNEMONIC).unwrap();
    let empty = CString::new("").unwrap();
    assert_eq!(
        authorize(3, 0, null(), &HASH),
        authorize(3, 0, empty.as_ptr(), &HASH)
    );
    let mut key = [0u8; 32];
    let mut same = [1u8; 32];
    unsafe {
        kms_l1_public_key(mnemonic.as_ptr(), 3, 0, null(), key.as_mut_ptr());
        kms_l1_public_key(mnemonic.as_ptr(), 3, 0, empty.as_ptr(), same.as_mut_ptr());
    }
    assert_eq!(key, same);

    // The length query and a short buffer answer at once under the slowest
    // scheme: an invalid mnemonic is not even looked at.
    let invalid = CString::new("not a mnemonic").unwrap();
    for tag in 1..=4u8 {
        let mut expected = 0usize;
        assert_eq!(
            unsafe { kms_l1_authorization_len(tag, &mut expected) },
            KMS_OK
        );
        let mut written = 0usize;
        let sized = unsafe {
            kms_l1_authorize_tx(
                invalid.as_ptr(),
                tag,
                0,
                null(),
                HASH.as_ptr(),
                null_mut(),
                0,
                &mut written,
            )
        };
        assert_eq!((sized, written), (KMS_OK, expected));
        let mut short = vec![0xaau8; expected - 1];
        let mut written = 0usize;
        let rc = unsafe {
            kms_l1_authorize_tx(
                invalid.as_ptr(),
                tag,
                0,
                null(),
                HASH.as_ptr(),
                short.as_mut_ptr(),
                short.len(),
                &mut written,
            )
        };
        assert_eq!((rc, written), (KMS_ERR_BUFFER_TOO_SMALL, expected));
        assert!(short.iter().all(|&byte| byte == 0xaa));
    }
    let mut out = vec![0u8; authorization_len(3)];
    let mut written = 0usize;
    let rc = unsafe {
        kms_l1_authorize_tx(
            invalid.as_ptr(),
            3,
            0,
            null(),
            HASH.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    assert_eq!(rc, KMS_ERR_CRYPTO);
}

#[test]
fn l1_refuses_unknown_tags() {
    let mnemonic = CString::new(MNEMONIC).unwrap();
    let mut key = [0u8; 32];
    let mut len = 0usize;
    for tag in [0u8, 5, 255] {
        unsafe {
            assert_eq!(
                kms_l1_authorization_len(tag, &mut len),
                KMS_ERR_INVALID_INPUT
            );
            let rc = kms_l1_public_key(mnemonic.as_ptr(), tag, 0, null(), key.as_mut_ptr());
            assert_eq!(rc, KMS_ERR_INVALID_INPUT);
            let rc = kms_l1_address(tag, HASH.as_ptr(), key.as_mut_ptr());
            assert_eq!(rc, KMS_ERR_INVALID_INPUT);
            let rc = kms_l1_authorize_tx(
                mnemonic.as_ptr(),
                tag,
                0,
                null(),
                HASH.as_ptr(),
                null_mut(),
                0,
                &mut len,
            );
            assert_eq!(rc, KMS_ERR_INVALID_INPUT);
        }
    }
}

#[test]
fn l1_refuses_null_pointers() {
    let mnemonic = CString::new(MNEMONIC).unwrap();
    let mut key = [0u8; 32];
    let mut len = 0usize;
    let mut valid = 9u8;
    unsafe {
        assert_eq!(
            kms_l1_authorization_len(1, null_mut()),
            KMS_ERR_NULL_POINTER
        );
        let rc = kms_l1_public_key(null(), 1, 0, null(), key.as_mut_ptr());
        assert_eq!(rc, KMS_ERR_NULL_POINTER);
        let rc = kms_l1_public_key(mnemonic.as_ptr(), 1, 0, null(), null_mut());
        assert_eq!(rc, KMS_ERR_NULL_POINTER);
        assert_eq!(
            kms_l1_address(1, null(), key.as_mut_ptr()),
            KMS_ERR_NULL_POINTER
        );
        assert_eq!(
            kms_l1_address(1, HASH.as_ptr(), null_mut()),
            KMS_ERR_NULL_POINTER
        );
        let rc = kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            1,
            0,
            null(),
            null(),
            null_mut(),
            0,
            &mut len,
        );
        assert_eq!(rc, KMS_ERR_NULL_POINTER);
        let rc = kms_l1_authorize_tx(null(), 1, 0, null(), HASH.as_ptr(), null_mut(), 0, &mut len);
        assert_eq!(rc, KMS_ERR_NULL_POINTER);
        assert_eq!(
            kms_l1_verify_tx(null(), 1, HASH.as_ptr(), &mut valid),
            KMS_ERR_NULL_POINTER
        );
        assert_eq!(
            kms_l1_verify_tx(null(), 0, HASH.as_ptr(), &mut valid),
            KMS_OK
        );
        assert_eq!(valid, 0);
        assert_eq!(
            kms_l1_verify_tx(HASH.as_ptr(), 32, null(), &mut valid),
            KMS_ERR_NULL_POINTER
        );
        assert_eq!(
            kms_l1_verify_tx(HASH.as_ptr(), 32, HASH.as_ptr(), null_mut()),
            KMS_ERR_NULL_POINTER
        );
    }
    // Sizing with nowhere to write the length is still not a crash.
    let rc = unsafe {
        kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            3,
            0,
            null(),
            HASH.as_ptr(),
            null_mut(),
            0,
            null_mut(),
        )
    };
    assert_eq!(rc, KMS_OK);
}

/// Invalid is 0; a tag this build does not have is an error, whatever
/// follows it.
#[test]
fn l1_verify_tells_invalid_from_cannot_judge() {
    let authorization = authorize(3, 0, null(), &HASH);
    assert_eq!(verify(&authorization, &HASH), (KMS_OK, 1));
    assert_eq!(verify(&authorization, &[8; 32]), (KMS_OK, 0));
    let mut tampered = authorization.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(verify(&tampered, &HASH), (KMS_OK, 0));
    assert_eq!(
        verify(&authorization[..authorization.len() - 1], &HASH),
        (KMS_OK, 0)
    );
    assert_eq!(verify(&authorization[..1], &HASH), (KMS_OK, 0));
    assert_eq!(verify(&authorization[..0], &HASH), (KMS_OK, 0));
    let mut long = authorization.clone();
    long.push(0);
    assert_eq!(verify(&long, &HASH), (KMS_OK, 0));
    // The same bytes under another known tag are of the wrong length or do not verify.
    let mut retagged = authorization.clone();
    retagged[0] = 4;
    assert_eq!(verify(&retagged, &HASH), (KMS_OK, 0));
    for unknown in [0u8, 5, 9, 255] {
        for len in [1, 2, authorization.len(), 100_000] {
            let mut bytes = vec![0u8; len];
            bytes[0] = unknown;
            let (rc, valid) = verify(&bytes, &HASH);
            assert_eq!(
                (rc, valid),
                (KMS_ERR_INVALID_INPUT, 9),
                "tag {unknown} len {len}"
            );
        }
    }
}

/// The edges of the output buffer: nothing is written past `out_len`, and a
/// NULL `out_written` is not written to.
#[test]
fn l1_authorize_respects_the_buffer_it_is_given() {
    let mnemonic = CString::new(MNEMONIC).unwrap();
    let needed = authorization_len(3);
    let expected = authorize(3, 0, null(), &HASH);

    // A larger buffer: the tail is untouched, and no length pointer is needed.
    let mut out = vec![0xaau8; needed + 16];
    let rc = unsafe {
        kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            3,
            0,
            null(),
            HASH.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            null_mut(),
        )
    };
    assert_eq!(rc, KMS_OK);
    assert_eq!(out[..needed], expected[..]);
    assert!(out[needed..].iter().all(|&byte| byte == 0xaa));

    let mut short = vec![0xaau8; needed - 1];
    let rc = unsafe {
        kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            3,
            0,
            null(),
            HASH.as_ptr(),
            short.as_mut_ptr(),
            short.len(),
            null_mut(),
        )
    };
    assert_eq!(rc, KMS_ERR_BUFFER_TOO_SMALL);
    assert!(short.iter().all(|&byte| byte == 0xaa));
}

/// What the core refuses comes back as an error: an account index of 2^31,
/// and text that is not UTF-8. Sizing does not look at the index.
#[test]
fn l1_refuses_a_hardened_index_and_text_that_is_not_utf8() {
    let mnemonic = CString::new(MNEMONIC).unwrap();
    let not_utf8 = CString::new(vec![0xffu8, 0xfe]).unwrap();
    let mut key = [0u8; 32];
    let mut out = vec![0u8; authorization_len(3)];
    let mut written = 0usize;
    unsafe {
        let rc = kms_l1_public_key(mnemonic.as_ptr(), 3, 1 << 31, null(), key.as_mut_ptr());
        assert_eq!(rc, KMS_ERR_CRYPTO);
        let rc = kms_l1_public_key(not_utf8.as_ptr(), 3, 0, null(), key.as_mut_ptr());
        assert_eq!(rc, KMS_ERR_INVALID_INPUT);
        let rc = kms_l1_public_key(mnemonic.as_ptr(), 3, 0, not_utf8.as_ptr(), key.as_mut_ptr());
        assert_eq!(rc, KMS_ERR_INVALID_INPUT);
        let rc = kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            3,
            1 << 31,
            null(),
            HASH.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        );
        assert_eq!(rc, KMS_ERR_CRYPTO);
        let rc = kms_l1_authorize_tx(
            mnemonic.as_ptr(),
            3,
            1 << 31,
            null(),
            HASH.as_ptr(),
            null_mut(),
            0,
            &mut written,
        );
        assert_eq!((rc, written), (KMS_OK, out.len()));
    }
}
