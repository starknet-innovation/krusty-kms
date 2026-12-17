use super::super::N;
use super::*;

#[test]
fn base_2b_reads_big_endian_digits() {
    let mut nibbles = [0; 4];
    base_2b(&[0xab, 0xcd], 4, &mut nibbles);
    assert_eq!(nibbles, [0xa, 0xb, 0xc, 0xd]);
    let mut words = [0; 2];
    base_2b(&[0xab, 0xcd, 0xef], 12, &mut words);
    assert_eq!(words, [0xabc, 0xdef]);
}

#[test]
fn wots_checksum_is_left_aligned() {
    // All-zero digits: checksum 32 * 15 = 480 = 0x1e0, shifted left by 4.
    let digits = wots_digits(&[0u8; N]);
    assert_eq!(&digits[LEN1..], &[0x1, 0xe, 0x0]);
}
