//! What the decoder refuses: bodies that break a rule, malformed bytes and
//! anything that is not canonical.

use super::*;

/// A valid encoding with the byte at `at` replaced.
fn with_byte(valid: &[u8], at: usize, byte: u8) -> Vec<u8> {
    let mut bytes = valid.to_vec();
    bytes[at] = byte;
    bytes
}

/// A body that breaks a rule, encoded as the reference would encode it: the
/// decoder must hold it to the same rule.
#[test]
fn encodings_of_bodies_that_break_a_rule_do_not_decode() {
    // In a transfer the signer set is at 81, the action at 82, the count at
    // 83 and the amount at 119. The last byte says there is no metadata.
    let valid = one_transfer().encode().unwrap();
    let mut zero_amount = valid.clone();
    zero_amount[119..135].fill(0);
    let mut no_transfers = valid[..83].to_vec();
    no_transfers.extend_from_slice(&[0; 5]);
    let alert = |signer_set: u8, level: u8| {
        let mut bytes = valid[..81].to_vec();
        bytes.extend_from_slice(&[signer_set, 2, level, 0]);
        bytes
    };
    assert_eq!(
        L1ActionBody::decode(&alert(0, 3)).unwrap(),
        owner(L1Action::Alert(3))
    );
    let mut broken = vec![
        (zero_amount, "no amount"),
        (no_transfers, "no recipient"),
        (with_byte(&valid, 81, 2), "only a recovery"),
        (alert(0, 4), "alert level"),
        (alert(1, 1), "not signed with"),
        (alert(2, 1), "only a recovery"),
        (zero_amount_with_metadata(), "no amount"),
    ];
    // An owner's change is valid whatever it names: signed by the guardian
    // alone, the same bytes are not.
    for change in recoveries_that_name_another_field() {
        let bytes = owner(L1Action::ChangeDefinition(change)).encode().unwrap();
        broken.push((with_byte(&bytes, 81, 2), "a recovery changes only"));
    }
    for (bytes, why) in broken {
        let error = L1ActionBody::decode(&bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

/// A transfer of no amount that carries metadata: the rules hold with it.
fn zero_amount_with_metadata() -> Vec<u8> {
    let mut bytes = with_metadata([7; 32], one_transfer()).encode().unwrap();
    bytes[119..135].fill(0);
    bytes
}

/// A body with metadata, then one byte more.
fn with_metadata_and_a_byte() -> Vec<u8> {
    let mut bytes = with_metadata([7; 32], one_transfer()).encode().unwrap();
    bytes.push(0);
    bytes
}

/// A body with metadata, less its last byte.
fn with_metadata_cut_short() -> Vec<u8> {
    let mut bytes = with_metadata([7; 32], one_transfer()).encode().unwrap();
    bytes.pop();
    bytes
}

#[test]
fn malformed_bytes_do_not_decode() {
    let valid = one_transfer().encode().unwrap();
    let mut trailing = valid.clone();
    trailing.push(0);
    // A change starts at 83 with the key hashes' option byte, then their
    // count. It ends with the guardian's byte and address, then the byte
    // that says there is no metadata.
    let change = owner(L1Action::ChangeDefinition(change_everything()))
        .encode()
        .unwrap();
    let malformed = [
        (vec![], "end early"),
        (with_byte(&valid, 0, 0), "version 0"),
        (with_byte(&valid, 0, 2), "version 2"),
        (with_byte(&valid, 81, 3), "signer set byte 3"),
        (with_byte(&valid, 82, 3), "action byte 3"),
        (with_byte(&valid, 83, 17), "17 transfers"),
        (with_byte(&valid, 86, 1), "16777217 transfers"),
        (with_byte(&valid, 83, 2), "end early"),
        (valid[..valid.len() - 1].to_vec(), "end early"),
        (trailing, "bytes after the body"),
        (with_byte(&change, 83, 2), "before the optional key hashes"),
        (with_byte(&change, 84, 9), "9 key hashes"),
        // The watchtowers' count follows 3 key hashes, the threshold, two
        // delays, the recovery delay and its own option byte.
        (
            with_byte(&change, 88 + 3 * 32 + 2 + 9 + 9 + 10 + 1, 9),
            "9 watchtowers",
        ),
        (
            with_byte(&change, change.len() - 34, 3),
            "guardian change byte 3",
        ),
        (
            with_byte(&valid, valid.len() - 1, 2),
            "byte 2 before the optional metadata",
        ),
        // Metadata announced, and none follows.
        (with_byte(&valid, valid.len() - 1, 1), "end early"),
        (with_metadata_cut_short(), "end early"),
        (with_metadata_and_a_byte(), "bytes after the body"),
    ];
    for (bytes, why) in malformed {
        let error = L1ActionBody::decode(&bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

/// Every prefix of a valid encoding is refused, and every single-byte change
/// to one is either refused or decodes to a body that encodes back to the
/// same bytes.
#[test]
fn decoding_is_canonical_and_never_panics() {
    for (name, body) in cases() {
        let valid = body.encode().unwrap();
        for end in 0..valid.len() {
            assert!(L1ActionBody::decode(&valid[..end]).is_err(), "{name} {end}");
        }
        for at in 0..valid.len() {
            for byte in [0, 1, 2, 3, 0xff] {
                let bytes = with_byte(&valid, at, byte);
                if let Ok(decoded) = L1ActionBody::decode(&bytes) {
                    assert_eq!(decoded.encode().unwrap(), bytes, "{name} {at}");
                }
            }
        }
    }
}
