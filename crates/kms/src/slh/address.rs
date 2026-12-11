//! The FIPS 205 address `ADRS` (§4.2) as its fields, with three encodings.
//! The account signer's hash suite absorbs the full one; the other two are
//! for the hash suites of the Starknet L1 signers and have no caller yet.
//!
//! ```text
//! layer            hypertree layer
//! tree             tree address within the layer (at most 63 bits here)
//! type             what the address names (Table 1)
//! key pair         WOTS+ or FORS key pair within the tree
//! chain / height   chain address, or tree height
//! hash / index     hash address, or tree index
//! ```

/// `ADRS` types (FIPS 205 Table 1).
#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum AddressType {
    WotsHash = 0,
    WotsPk = 1,
    Tree = 2,
    ForsTree = 3,
    ForsRoots = 4,
    WotsPrf = 5,
    ForsPrf = 6,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Address {
    layer: u32,
    tree: u64,
    kind: u32,
    key_pair: u32,
    chain_or_height: u32,
    hash_or_index: u32,
}

impl Address {
    /// The full 32-byte address (FIPS 205 §4.2), all big-endian: the layer
    /// word, the 12-byte tree address, then the type, key pair, chain or
    /// height, and hash or index words.
    pub(crate) fn fips_bytes(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&self.layer.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.tree.to_be_bytes());
        bytes[16..20].copy_from_slice(&self.kind.to_be_bytes());
        bytes[20..].copy_from_slice(&self.tail_be());
        bytes
    }

    /// The 22-byte compressed address `ADRSc` of the SHA-2 instantiation
    /// (FIPS 205 §11.2): one byte of layer, eight of tree, one of type, then
    /// the last three words. The layer and the type keep their low byte, as
    /// the standard defines; both are below 256 for every parameter set.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "first used by the Starknet L1 signers")
    )]
    pub(crate) fn compressed_bytes(&self) -> [u8; 22] {
        let mut bytes = [0u8; 22];
        bytes[0] = self.layer as u8;
        bytes[1..9].copy_from_slice(&self.tree.to_be_bytes());
        bytes[9] = self.kind as u8;
        bytes[10..].copy_from_slice(&self.tail_be());
        bytes
    }

    /// Starknet L1's 20-byte address, five little-endian words:
    /// `layer | type << 16`, the tree's low then high 32 bits,
    /// `key pair | (chain or height) << 16`, and the hash address or tree
    /// index. The four fields that share a word must each fit 16 bits; every
    /// value the 128s parameters produce does.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "first used by the Starknet L1 signers")
    )]
    pub(crate) fn l1_bytes(&self) -> [u8; 20] {
        debug_assert!(
            [self.layer, self.kind, self.key_pair, self.chain_or_height]
                .iter()
                .all(|&field| field < 1 << 16),
            "an address field overflows its half word"
        );
        let words = [
            self.layer | (self.kind << 16),
            self.tree as u32,
            (self.tree >> 32) as u32,
            self.key_pair | (self.chain_or_height << 16),
            self.hash_or_index,
        ];
        let mut bytes = [0u8; 20];
        for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *chunk = word.to_le_bytes();
        }
        bytes
    }

    /// Key pair, chain or height, hash or index: three big-endian words.
    fn tail_be(&self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[..4].copy_from_slice(&self.key_pair.to_be_bytes());
        bytes[4..8].copy_from_slice(&self.chain_or_height.to_be_bytes());
        bytes[8..].copy_from_slice(&self.hash_or_index.to_be_bytes());
        bytes
    }

    pub(crate) fn set_layer(&mut self, layer: u32) {
        self.layer = layer;
    }

    pub(crate) fn set_tree(&mut self, tree: u64) {
        self.tree = tree;
    }

    /// `setTypeAndClear`: sets the type and zeroes the three words after it.
    pub(crate) fn set_type_and_clear(&mut self, kind: AddressType) {
        self.kind = kind as u32;
        self.key_pair = 0;
        self.chain_or_height = 0;
        self.hash_or_index = 0;
    }

    pub(crate) fn set_key_pair(&mut self, key_pair: u32) {
        self.key_pair = key_pair;
    }

    pub(crate) fn set_chain(&mut self, chain: u32) {
        self.chain_or_height = chain;
    }

    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.chain_or_height = height;
    }

    pub(crate) fn set_hash(&mut self, hash: u32) {
        self.hash_or_index = hash;
    }

    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.hash_or_index = index;
    }

    /// A copy of this address with another type and the same key pair, as
    /// FIPS 205 builds `skADRS` and `wotspkADRS`.
    pub(crate) fn with_type_keeping_key_pair(&self, kind: AddressType) -> Self {
        let mut other = *self;
        other.set_type_and_clear(kind);
        other.set_key_pair(self.key_pair);
        other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Address {
        let mut adrs = Address::default();
        adrs.set_layer(6);
        adrs.set_tree(0x0102_0304_0506_0708);
        adrs.set_type_and_clear(AddressType::ForsTree);
        adrs.set_key_pair(0x0a0b);
        adrs.set_tree_height(5);
        adrs.set_tree_index(0x0c0d_0e0f);
        adrs
    }

    #[test]
    fn fips_bytes_lay_out_big_endian_words() {
        let bytes = sample().fips_bytes();
        assert_eq!(bytes[..4], [0, 0, 0, 6]);
        assert_eq!(bytes[4..16], [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(bytes[16..20], [0, 0, 0, 3]);
        assert_eq!(
            bytes[20..],
            [0, 0, 0x0a, 0x0b, 0, 0, 0, 5, 0x0c, 0x0d, 0x0e, 0x0f]
        );
    }

    /// FIPS 205 §11.2: layer (1 byte), tree (8), type (1), then the last
    /// three words.
    #[test]
    fn compressed_bytes_are_the_22_byte_adrsc() {
        assert_eq!(
            sample().compressed_bytes(),
            [6, 1, 2, 3, 4, 5, 6, 7, 8, 3, 0, 0, 0x0a, 0x0b, 0, 0, 0, 5, 0x0c, 0x0d, 0x0e, 0x0f]
        );
    }

    /// The layer and the type differ in the sample, so a swap would show.
    #[test]
    fn l1_bytes_pack_five_little_endian_words() {
        assert_eq!(
            sample().l1_bytes(),
            [6, 0, 3, 0, 8, 7, 6, 5, 4, 3, 2, 1, 0x0b, 0x0a, 5, 0, 0x0f, 0x0e, 0x0d, 0x0c]
        );
    }

    /// `ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]`.
    #[test]
    fn compressed_bytes_are_cut_from_the_full_address() {
        let (full, compressed) = (sample().fips_bytes(), sample().compressed_bytes());
        let cut = [&full[3..4], &full[8..16], &full[19..20], &full[20..]].concat();
        assert_eq!(compressed.as_slice(), cut);
    }

    /// The reference implementation's own sample, and the largest value each
    /// shared half word holds.
    #[test]
    fn l1_bytes_hold_sixteen_bits_per_shared_field() {
        let mut adrs = Address::default();
        adrs.set_layer(3);
        adrs.set_tree(0x0012_3456_789a_bcde);
        adrs.set_type_and_clear(AddressType::Tree);
        adrs.set_key_pair(0x1ff);
        adrs.set_tree_height(7);
        adrs.set_tree_index(0xdead_beef);
        assert_eq!(
            adrs.l1_bytes(),
            [
                3, 0, 2, 0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 0, 0xff, 1, 7, 0, 0xef, 0xbe,
                0xad, 0xde
            ]
        );
        adrs.set_layer(0xffff);
        adrs.set_key_pair(0xffff);
        adrs.set_chain(0xffff);
        let bytes = adrs.l1_bytes();
        assert_eq!(bytes[..4], [0xff, 0xff, 2, 0]);
        assert_eq!(bytes[12..16], [0xff; 4]);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "overflows its half word")]
    fn l1_bytes_stop_on_a_field_past_sixteen_bits() {
        let mut adrs = Address::default();
        adrs.set_key_pair(1 << 16);
        adrs.l1_bytes();
    }

    #[test]
    fn changing_the_type_clears_what_follows_and_can_keep_the_key_pair() {
        let cleared = {
            let mut adrs = sample();
            adrs.set_type_and_clear(AddressType::WotsHash);
            adrs.fips_bytes()
        };
        assert_eq!(cleared[16..], [0; 16]);
        let kept = sample()
            .with_type_keeping_key_pair(AddressType::ForsRoots)
            .fips_bytes();
        assert_eq!(
            kept[16..],
            [0, 0, 0, 4, 0, 0, 0x0a, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }
}
