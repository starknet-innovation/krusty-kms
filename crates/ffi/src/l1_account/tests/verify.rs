use super::*;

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

/// Only the tag is read from an input longer than any authorization: a valid
/// authorization followed by more bytes is invalid, and a known tag with an
/// absurd length reads one byte.
#[test]
fn l1_verify_reads_no_further_than_an_authorization() {
    for tag in [1u8, 3] {
        let authorization = authorize(tag, 0, null(), &HASH);
        for extra in [2usize, 20_000, 100_000] {
            let mut long = authorization.clone();
            long.resize(authorization.len() + extra, 0);
            assert_eq!(verify(&long, &HASH), (KMS_OK, 0), "tag {tag} extra {extra}");
        }
    }
    let one = [3u8];
    let mut valid = 9u8;
    let rc = unsafe { kms_l1_verify_tx(one.as_ptr(), 1, HASH.as_ptr(), &mut valid) };
    assert_eq!((rc, valid), (KMS_OK, 0));
}
