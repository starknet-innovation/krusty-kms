//! What the decoder refuses that no body encodes to: malformed bytes and
//! anything that is not canonical.

use super::*;

/// A valid encoding with the byte at `at` replaced.
fn with_byte(valid: &[u8], at: usize, byte: u8) -> Vec<u8> {
    let mut bytes = valid.to_vec();
    bytes[at] = byte;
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

fn refuses(malformed: &[(Vec<u8>, &str)]) {
    for (bytes, why) in malformed {
        let error = L1TransactionBody::decode(bytes).unwrap_err();
        assert!(
            matches!(error, KmsError::DeserializationError(_)),
            "{error}"
        );
        assert!(error.to_string().contains(why), "{error}");
    }
}

#[test]
fn malformed_bodies_do_not_decode() {
    // In a transfer the action is at 57, the triplet's position at 58, the
    // count at 59 and the byte that says there is no metadata at 108.
    let valid = one_transfer().encode().unwrap();
    assert_eq!(valid.len(), 109);
    let mut trailing = valid.clone();
    trailing.push(0);
    let level = alert(3).encode().unwrap();
    refuses(&[
        (vec![], "end early"),
        (with_byte(&valid, 0, 0), "version 0"),
        (with_byte(&valid, 0, 2), "version 2"),
        (with_byte(&valid, 57, 3), "action byte 3"),
        (with_byte(&valid, 58, 6), "triplet 6"),
        (with_byte(&valid, 59, 17), "17 transfers"),
        (with_byte(&valid, 59, 255), "255 transfers"),
        (with_byte(&valid, 59, 2), "end early"),
        (valid[..valid.len() - 1].to_vec(), "end early"),
        (trailing, "bytes after the body"),
        (with_byte(&level, 58, 12), "delay byte 12"),
        (with_byte(&level, 58, 255), "delay byte 255"),
        (
            with_byte(&valid, 108, 2),
            "byte 2 before the optional metadata",
        ),
        // Metadata announced, and none follows.
        (with_byte(&valid, 108, 1), "end early"),
        (with_metadata_cut_short(), "end early"),
        (with_metadata_and_a_byte(), "bytes after the body"),
    ]);
}

/// The body had a priority after its price until the network dropped it.
/// The first vector's encoding as it was then is not a body now: the
/// priority's first bytes are read as the action, a triplet and a count
/// of 154.
#[test]
fn the_first_vector_with_its_earlier_priority_does_not_decode() {
    let valid = one_transfer().encode().unwrap();
    let mut earlier = valid[..57].to_vec();
    earlier.extend_from_slice(&1_000_000_000u128.to_le_bytes());
    earlier.extend_from_slice(&valid[57..]);
    assert_eq!(earlier.len(), 125);
    refuses(&[(earlier, "154 transfers")]);
}

#[test]
fn malformed_policies_do_not_decode() {
    // After the action at 57 and the triplet's position at 58, a policy of
    // one key has: the count of keys at 59, the count of the key's public
    // keys at 60, the scheme tag at 61 and the key to 93; the transfer
    // triplets' count at 94 and the one row at 95 to 97; the same for
    // policy changes at 98 to 101; the guardian's option byte at 102, the
    // watchers' count at 103, the threshold as guardian at 104 and 105, the
    // threshold as watcher's option byte at 106, the delayed fee cap at 107
    // to 122 and the metadata's option byte at 123.
    let policy = L1AccountPolicy::single_key(public_key(2, 1));
    let valid = change(0, policy).encode().unwrap();
    assert_eq!(valid.len(), 124);
    refuses(&[
        (with_byte(&valid, 59, 13), "13 keys"),
        (with_byte(&valid, 60, 0), "a key of 0 public keys"),
        (with_byte(&valid, 60, 3), "a key of 3 public keys"),
        (with_byte(&valid, 61, 0), "scheme tag 0"),
        (with_byte(&valid, 61, 5), "scheme tag 5"),
        (with_byte(&valid, 94, 7), "7 transfer triplets"),
        (
            with_byte(&valid, 95, 2),
            "byte 2 for the flag guardian required",
        ),
        (with_byte(&valid, 97, 12), "delay byte 12"),
        (with_byte(&valid, 98, 7), "7 policy change triplets"),
        (
            with_byte(&valid, 102, 2),
            "byte 2 before the optional guardian",
        ),
        (with_byte(&valid, 103, 7), "7 watchers"),
        (
            with_byte(&valid, 104, 2),
            "byte 2 before the optional threshold as guardian",
        ),
        (
            with_byte(&valid, 106, 2),
            "byte 2 before the optional threshold as watcher",
        ),
        // A second public key announced, a guardian, a watcher: each takes
        // bytes the encoding does not have. The second key's tag is read
        // where the transfer triplets were.
        (with_byte(&valid, 60, 2), "end early"),
        (with_byte(&valid, 102, 1), "end early"),
        (with_byte(&valid, 103, 1), "end early"),
        // A policy as it was before it had a fee cap.
        ([&valid[..107], &valid[123..]].concat(), "end early"),
    ]);
}

/// Every prefix of a valid encoding is refused, and every single-byte change
/// to one is either refused or decodes to a body that encodes back to the
/// same bytes.
#[test]
fn decoding_is_canonical_and_never_panics() {
    for (name, body) in cases() {
        let valid = body.encode().unwrap();
        for end in 0..valid.len() {
            assert!(
                L1TransactionBody::decode(&valid[..end]).is_err(),
                "{name} {end}"
            );
        }
        for at in 0..valid.len() {
            for byte in 0..=255 {
                let bytes = with_byte(&valid, at, byte);
                if let Ok(decoded) = L1TransactionBody::decode(&bytes) {
                    assert_eq!(decoded.encode().unwrap(), bytes, "{name} {at}");
                }
            }
        }
    }
}
