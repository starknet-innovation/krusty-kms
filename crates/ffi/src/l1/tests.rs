use crate::error::*;
use crate::l1::*;
use krusty_kms::l1_account::{L1_MAX_AUTHORIZATION_BYTES, L1_MAX_TEXT_BYTES};
use krusty_kms::l1_devnet::{
    L1_MAX_BODY_BYTES, L1_MAX_DEFINITION_BYTES, L1_MAX_JSON_BYTES, L1_MAX_TRANSACTION_BYTES,
};
use std::ptr::{null, null_mut};

const WORDS: &[u8] = b"abandon abandon abandon abandon abandon abandon \
                       abandon abandon abandon abandon abandon about";
const HASH: [u8; 32] = [17; 32];

#[test]
fn nulls_lengths_and_invalid_utf8_fail_without_output() {
    let mut out = [0xa5; 32];
    let mut written = usize::MAX;
    for (ptr, len, tag, index, expected) in [
        (null(), 12, 3, 0, KMS_ERR_NULL_POINTER),
        (null(), 0, 3, 0, KMS_ERR_INVALID_INPUT),
        (WORDS.as_ptr(), WORDS.len(), 259, 0, KMS_ERR_INVALID_INPUT),
        (
            WORDS.as_ptr(),
            WORDS.len(),
            3,
            1 << 31,
            KMS_ERR_INVALID_INPUT,
        ),
        (WORDS.as_ptr(), usize::MAX, 3, 0, KMS_ERR_INVALID_INPUT),
        (
            WORDS.as_ptr(),
            L1_MAX_TEXT_BYTES + 1,
            3,
            0,
            KMS_ERR_INVALID_INPUT,
        ),
        (b"\xff".as_ptr(), 1, 3, 0, KMS_ERR_INVALID_INPUT),
    ] {
        let status = unsafe {
            kms_l1_public_key(
                ptr,
                len,
                null(),
                0,
                tag,
                index,
                out.as_mut_ptr(),
                out.len(),
                &mut written,
            )
        };
        assert_eq!(status, expected);
        assert_eq!(written, 0);
        assert_eq!(out, [0xa5; 32]);
    }
}

#[test]
fn address_output_pointers_and_lengths_are_checked() {
    let mut out = [0xa5; 32];
    let mut written = 0;
    unsafe {
        assert_eq!(
            kms_l1_address(3, HASH.as_ptr(), 32, null_mut(), 1, &mut written),
            KMS_ERR_NULL_POINTER
        );
        assert_eq!(
            kms_l1_address(
                3,
                HASH.as_ptr(),
                32,
                out.as_mut_ptr(),
                out.len(),
                null_mut()
            ),
            KMS_ERR_NULL_POINTER
        );
        assert_eq!(
            kms_l1_address(3, HASH.as_ptr(), 31, null_mut(), 0, &mut written),
            KMS_ERR_INVALID_INPUT
        );
    }
}

#[test]
fn overlong_requests_are_rejected() {
    let input = [0; L1_MAX_JSON_BYTES + 1];
    let mut written = 0;
    unsafe {
        assert_eq!(
            kms_l1_devnet_encode_body(
                input.as_ptr(),
                L1_MAX_JSON_BYTES + 1,
                null_mut(),
                0,
                &mut written
            ),
            KMS_ERR_INVALID_INPUT
        );
        assert_eq!(
            kms_l1_devnet_transaction_hash(
                input.as_ptr(),
                L1_MAX_BODY_BYTES + 1,
                null_mut(),
                0,
                &mut written
            ),
            KMS_ERR_INVALID_INPUT
        );
    }
}

#[test]
fn signature_capacity_is_checked_before_writing() {
    let mut written = 0;
    let mut out = [0xa5; L1_MAX_AUTHORIZATION_BYTES];
    let mut sign = |tag, len, ptr, capacity| unsafe {
        kms_authorize_l1_transaction(
            WORDS.as_ptr(),
            WORDS.len(),
            null(),
            0,
            tag,
            0,
            HASH.as_ptr(),
            len,
            ptr,
            capacity,
            &mut written,
        )
    };
    assert_eq!(sign(1, 31, null_mut(), 0), KMS_ERR_INVALID_INPUT);
    assert_eq!(sign(3, 32, null_mut(), 0), KMS_OK);
    assert_eq!(
        sign(3, 32, out.as_mut_ptr(), out.len() - 1),
        KMS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(written, out.len());
    assert_eq!(out, [0xa5; L1_MAX_AUTHORIZATION_BYTES]);
}

#[test]
fn verification_clears_stale_success_on_every_failure() {
    let out = [0xa5; 1];
    let mut valid = 1;
    unsafe {
        assert_eq!(
            kms_verify_l1_authorization(null(), 0, HASH.as_ptr(), 32, &mut valid),
            KMS_OK
        );
        assert_eq!(valid, 0);
        for len in [1, usize::MAX] {
            valid = 1;
            assert_eq!(
                kms_verify_l1_authorization(out.as_ptr(), len, HASH.as_ptr(), 32, &mut valid),
                KMS_ERR_INVALID_INPUT
            );
            assert_eq!(valid, 0);
        }
        assert_eq!(
            kms_verify_l1_authorization(out.as_ptr(), 1, HASH.as_ptr(), 32, null_mut()),
            KMS_ERR_NULL_POINTER
        );
    }
}

#[test]
fn portable_buffers_support_nul_and_match_the_native_signer() {
    let pass = "café🔐\0suffix";
    let mut out = [0; L1_MAX_AUTHORIZATION_BYTES];
    let mut written = 0;
    let rc = unsafe {
        kms_authorize_l1_transaction(
            WORDS.as_ptr(),
            WORDS.len(),
            pass.as_ptr(),
            pass.len(),
            4,
            i32::MAX as u32,
            HASH.as_ptr(),
            HASH.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    assert_eq!(rc, KMS_OK);
    let words = std::str::from_utf8(WORDS).unwrap();
    let scheme = krusty_kms::L1Scheme::SlhDsaSha2_128f;
    let expected =
        krusty_kms::l1_authorize_tx(words, Some(pass), scheme, i32::MAX as u32, &HASH).unwrap();
    assert_eq!(&out[..written], expected);
    let mut valid = 0;
    for expected in [1, 0] {
        let rc = unsafe {
            kms_verify_l1_authorization(out.as_ptr(), written, HASH.as_ptr(), 32, &mut valid)
        };
        assert_eq!(rc, KMS_OK);
        assert_eq!(valid, expected);
        out[1337] ^= 1;
    }
}

#[test]
fn definition_size_query_and_short_buffer_are_atomic() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../kms/tests/fixtures/l1_definition_vectors.json"
    ))
    .unwrap();
    let input = vectors[1]["request"].to_string();
    let mut out = [0xa5; L1_MAX_DEFINITION_BYTES];
    let encode = |ptr, cap, written| unsafe {
        kms_l1_devnet_encode_definition(input.as_ptr(), input.len(), ptr, cap, written)
    };
    let mut written = 0;
    assert_eq!(encode(null_mut(), 0, &mut written), KMS_OK);
    assert_eq!(written, out.len());
    written = 0;
    assert_eq!(
        encode(out.as_mut_ptr(), out.len() - 1, &mut written),
        KMS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(written, out.len());
    assert_eq!(out, [0xa5; L1_MAX_DEFINITION_BYTES]);
    assert_eq!(encode(out.as_mut_ptr(), out.len(), &mut written), KMS_OK);
    assert_eq!(written, out.len());
    assert_eq!(hex::encode(out), vectors[1]["encoded"]);
}

fn max_body_and_hash() -> ([u8; L1_MAX_BODY_BYTES], [u8; 32]) {
    let requests: serde_json::Value = serde_json::from_str(include_str!(
        "../../../kms/tests/fixtures/l1_request_vectors.json"
    ))
    .unwrap();
    let request = requests["max_transfers"].to_string();
    let mut body = [0; L1_MAX_BODY_BYTES];
    let mut hash = [0; 32];
    let mut written = 0;
    unsafe {
        assert_eq!(
            kms_l1_devnet_encode_body(
                request.as_ptr(),
                request.len(),
                body.as_mut_ptr(),
                body.len(),
                &mut written
            ),
            KMS_OK
        );
        assert_eq!(written, body.len());
        assert_eq!(
            kms_l1_devnet_transaction_hash(
                body.as_ptr(),
                body.len(),
                hash.as_mut_ptr(),
                hash.len(),
                &mut written
            ),
            KMS_OK
        );
        assert_eq!(written, hash.len());
    }
    (body, hash)
}

fn sign(hash: &[u8; 32], index: u32) -> Vec<u8> {
    krusty_kms::l1_authorize_tx(
        std::str::from_utf8(WORDS).unwrap(),
        None,
        krusty_kms::L1Scheme::SlhBlake2s128f,
        index,
        hash,
    )
    .unwrap()
}

#[test]
fn assembly_checks_every_role_before_copying_a_transaction() {
    let (body, hash) = max_body_and_hash();
    let owner = sign(&hash, 0);
    let guardian = sign(&hash, 1);
    let mut written = 0;
    let mut out = [0xa5; L1_MAX_TRANSACTION_BYTES];
    let mut assemble = |owner: &[u8], guardian: &[u8], ptr, capacity| unsafe {
        kms_l1_devnet_encode_transaction(
            body.as_ptr(),
            body.len(),
            owner.as_ptr(),
            owner.len(),
            guardian.as_ptr(),
            guardian.len(),
            ptr,
            capacity,
            &mut written,
        )
    };
    assert_ne!(assemble(&owner, &[], out.as_mut_ptr(), out.len()), KMS_OK);
    assert_ne!(
        assemble(
            &owner,
            &guardian[..guardian.len() - 1],
            out.as_mut_ptr(),
            out.len()
        ),
        KMS_OK
    );
    let mut corrupt = guardian.clone();
    corrupt[99] ^= 1;
    assert_ne!(
        assemble(&owner, &corrupt, out.as_mut_ptr(), out.len()),
        KMS_OK
    );
    assert_eq!(
        assemble(&owner, &guardian, out.as_mut_ptr(), out.len() - 1),
        KMS_ERR_BUFFER_TOO_SMALL
    );
    assert_eq!(out, [0xa5; L1_MAX_TRANSACTION_BYTES]);
    assert_eq!(
        assemble(&owner, &guardian, out.as_mut_ptr(), out.len()),
        KMS_OK
    );
    assert_eq!(written, out.len());
    assert_eq!(
        krusty_kms::l1_devnet::Transaction::decode(&out)
            .unwrap()
            .body
            .tx_hash()
            .unwrap(),
        hash
    );
}

#[test]
fn c_allocation_limits_track_the_codec() {
    let header = include_str!("../../../../packages/kms-c/include/kms.h");
    for (name, value) in [
        ("TEXT", L1_MAX_TEXT_BYTES),
        ("JSON", L1_MAX_JSON_BYTES),
        ("BODY", L1_MAX_BODY_BYTES),
        ("DEFINITION", L1_MAX_DEFINITION_BYTES),
        ("AUTHORIZATION", L1_MAX_AUTHORIZATION_BYTES),
        ("TRANSACTION", L1_MAX_TRANSACTION_BYTES),
    ] {
        let line = format!("#define KMS_L1_MAX_{name}_BYTES {value}");
        assert!(header.lines().any(|l| l == line));
    }
}
