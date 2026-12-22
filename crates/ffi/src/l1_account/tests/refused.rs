use super::*;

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
            not_utf8.as_ptr(),
            3,
            0,
            null(),
            HASH.as_ptr(),
            null_mut(),
            0,
            &mut written,
        );
        assert_eq!(rc, KMS_ERR_INVALID_INPUT);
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
