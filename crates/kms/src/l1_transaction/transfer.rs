//! The payments of a transfer and the token they are in.

use super::codec::{malformed, over_cap, write_list, Reader};
use super::L1_MAX_TRANSFERS;
use krusty_kms_common::Result;

/// The token a transfer pays, one for all its recipients. The network has
/// one, and refuses any other ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum L1TokenId {
    /// STRK, the token fees are paid in.
    Strk,
}

impl L1TokenId {
    /// Every token the network has.
    const ALL: [Self; 1] = [Self::Strk];

    /// The token's number on the wire: 0 for STRK.
    pub fn number(self) -> u16 {
        match self {
            Self::Strk => 0,
        }
    }

    /// The token of that number, if the network has one.
    pub fn from_number(number: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|token| token.number() == number)
    }

    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let number = reader.u16()?;
        Self::from_number(number).ok_or_else(|| malformed(format!("unknown token ID {number}")))
    }
}

/// One transfer of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L1Transfer {
    /// The address that is paid.
    pub recipient: [u8; 32],
    /// The amount in base units, above zero.
    pub amount: u128,
}

/// The first rule the transfers of `sender` break.
pub(super) fn broken_rule(sender: &[u8; 32], transfers: &[L1Transfer]) -> Option<String> {
    if let Some(rule) = over_cap(transfers.len(), "transfers", L1_MAX_TRANSFERS) {
        return Some(rule);
    }
    if transfers.iter().any(|transfer| transfer.amount == 0) {
        return Some("a transfer of no amount".into());
    }
    if transfers
        .iter()
        .any(|transfer| transfer.recipient == *sender)
    {
        return Some("a transfer to the sender".into());
    }
    transfers
        .windows(2)
        .any(|pair| pair[0].recipient >= pair[1].recipient)
        .then(|| "recipients that do not strictly increase".into())
}

pub(super) fn write(out: &mut Vec<u8>, transfers: &[L1Transfer]) {
    write_list(out, transfers, |out, transfer| {
        out.extend_from_slice(&transfer.recipient);
        out.extend_from_slice(&transfer.amount.to_le_bytes());
    });
}

pub(super) fn read(reader: &mut Reader<'_>) -> Result<Vec<L1Transfer>> {
    reader.list("transfers", L1_MAX_TRANSFERS, |reader| {
        Ok(L1Transfer {
            recipient: reader.array()?,
            amount: reader.u128()?,
        })
    })
}
