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
    // In a transfer the flags are at 1, the action at 58, the triplet's
    // position at 59, the token's ID at 60 and 61, the count at 62 and the
    // metadata's length at 111 and 112.
    let valid = one_transfer().encode().unwrap();
    assert_eq!(valid.len(), 113);
    let mut trailing = valid.clone();
    trailing.push(0);
    let level = alert(3).encode().unwrap();
    refuses(&[
        (vec![], "end early"),
        (with_byte(&valid, 0, 0), "version 0"),
        (with_byte(&valid, 0, 2), "version 2"),
        (valid[..1].to_vec(), "end early"),
        (with_byte(&valid, 1, 1), "flags 1,"),
        (with_byte(&valid, 1, 128), "flags 128,"),
        (with_byte(&valid, 58, 3), "action byte 3"),
        (with_byte(&valid, 59, 6), "triplet 6"),
        (with_byte(&valid, 60, 1), "token ID 1"),
        (with_byte(&valid, 61, 1), "token ID 256"),
        (with_byte(&valid, 62, 17), "17 transfers"),
        (with_byte(&valid, 62, 255), "255 transfers"),
        (with_byte(&valid, 62, 2), "end early"),
        (valid[..valid.len() - 1].to_vec(), "end early"),
        (trailing, "bytes after the body"),
        (with_byte(&level, 59, 12), "delay byte 12"),
        (with_byte(&level, 59, 255), "delay byte 255"),
        (with_byte(&valid, 111, 1), "metadata of 1 bytes"),
        (with_byte(&valid, 111, 33), "metadata of 33 bytes"),
        (with_byte(&valid, 112, 1), "metadata of 256 bytes"),
        // Metadata announced, and none follows.
        (with_byte(&valid, 111, 32), "end early"),
        (with_metadata_cut_short(), "end early"),
        (with_metadata_and_a_byte(), "bytes after the body"),
    ]);
}

/// The first vector as the network had it before the flags, the token and
/// the metadata's length, and as 4.3.0 wrote it, with a priority after its
/// price: the sender's first byte is read as the flags. With a sender whose
/// first byte is zero the reader goes on, a byte ahead, and takes the
/// recipient's first bytes for a token.
#[test]
fn the_first_vector_in_earlier_formats_does_not_decode() {
    let valid = one_transfer().encode().unwrap();
    let earlier = [&valid[..1], &valid[2..60], &valid[62..112]].concat();
    assert_eq!(earlier.len(), 109);
    let priority = 1_000_000_000u128.to_le_bytes();
    let with_priority = [&earlier[..57], &priority[..], &earlier[57..]].concat();
    assert_eq!(with_priority.len(), 125);
    refuses(&[
        (with_byte(&earlier, 1, 0), "token ID 257"),
        (earlier, "flags 170,"),
        (with_priority, "flags 170,"),
    ]);
}

#[test]
fn malformed_policies_do_not_decode() {
    // After the action at 58 and the triplet's position at 59, a policy of
    // one key has: the count of keys at 60, the count of the key's public
    // keys at 61, the scheme tag at 62 and the key to 94; the transfer
    // triplets' count at 95 and the one row at 96 to 98; the same for
    // policy changes at 99 to 102; the guardian's option byte at 103, the
    // watchers' count at 104, the threshold as guardian at 105 and 106, the
    // threshold as watcher's option byte at 107, the delayed fee cap at 108
    // to 123 and the metadata's length at 124 and 125.
    let policy = L1AccountPolicy::single_key(public_key(2, 1));
    let valid = change(0, policy).encode().unwrap();
    assert_eq!(valid.len(), 126);
    refuses(&[
        (with_byte(&valid, 60, 13), "13 keys"),
        (with_byte(&valid, 61, 0), "a key of 0 public keys"),
        (with_byte(&valid, 61, 3), "a key of 3 public keys"),
        (with_byte(&valid, 62, 0), "scheme tag 0"),
        (with_byte(&valid, 62, 5), "scheme tag 5"),
        (with_byte(&valid, 95, 7), "7 transfer triplets"),
        (
            with_byte(&valid, 96, 2),
            "byte 2 for the flag guardian required",
        ),
        (with_byte(&valid, 98, 12), "delay byte 12"),
        (with_byte(&valid, 99, 7), "7 policy change triplets"),
        (
            with_byte(&valid, 103, 2),
            "byte 2 before the optional guardian",
        ),
        (with_byte(&valid, 104, 7), "7 watchers"),
        (
            with_byte(&valid, 105, 2),
            "byte 2 before the optional threshold as guardian",
        ),
        (
            with_byte(&valid, 107, 2),
            "byte 2 before the optional threshold as watcher",
        ),
        // A second public key announced, a guardian, a watcher: each takes
        // bytes the encoding does not have. The second key's tag is read
        // where the transfer triplets were.
        (with_byte(&valid, 61, 2), "end early"),
        (with_byte(&valid, 103, 1), "end early"),
        (with_byte(&valid, 104, 1), "end early"),
        // A policy as it was before it had a fee cap.
        ([&valid[..108], &valid[124..]].concat(), "end early"),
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
