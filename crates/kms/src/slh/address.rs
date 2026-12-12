//! The full 32-byte FIPS 205 address `ADRS` (§4.2).
//!
//! ```text
//! bytes  0..4   layer address
//! bytes  4..16  tree address (big-endian; the top 4 bytes stay zero)
//! bytes 16..20  type
//! bytes 20..24  key pair address
//! bytes 24..28  chain address / tree height
//! bytes 28..32  hash address / tree index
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
pub(crate) struct Address([u8; 32]);

impl Address {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn set_word(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn word(&self, offset: usize) -> u32 {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&self.0[offset..offset + 4]);
        u32::from_be_bytes(bytes)
    }

    pub(crate) fn set_layer(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    pub(crate) fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// `setTypeAndClear`: sets the type and zeroes the three words after it.
    pub(crate) fn set_type_and_clear(&mut self, kind: AddressType) {
        self.set_word(16, kind as u32);
        self.0[20..32].fill(0);
    }

    pub(crate) fn set_key_pair(&mut self, key_pair: u32) {
        self.set_word(20, key_pair);
    }

    pub(crate) fn key_pair(&self) -> u32 {
        self.word(20)
    }

    pub(crate) fn set_chain(&mut self, chain: u32) {
        self.set_word(24, chain);
    }

    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.set_word(24, height);
    }

    pub(crate) fn set_hash(&mut self, hash: u32) {
        self.set_word(28, hash);
    }

    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.set_word(28, index);
    }

    /// A copy of this address with another type and the same key pair, as
    /// FIPS 205 builds `skADRS` and `wotspkADRS`.
    pub(crate) fn with_type_keeping_key_pair(&self, kind: AddressType) -> Self {
        let mut other = *self;
        other.set_type_and_clear(kind);
        other.set_key_pair(self.key_pair());
        other
    }
}
