//! Strict JSON primitives shared by all wallet bindings.

use super::SignerSet;
use serde::de::{self, Deserialize, Deserializer, Error, Visitor};
use std::{fmt, marker::PhantomData, str::FromStr};

/// Serde derives also accept positional arrays for structs. Wallet inputs
/// require named fields even for a change with no fields.
pub(super) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Fields<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Fields<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Fields(PhantomData))
    }
}

/// Ignore any length hint and check the cap before growing the list.
pub(super) struct List<T, const MAX: usize>(pub Vec<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for List<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Items<T, const MAX: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Items<T, MAX> {
            type Value = List<T, MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "at most {MAX} items")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::with_capacity(MAX);
                for _ in 0..MAX {
                    let Some(item) = seq.next_element()? else {
                        return Ok(List(items));
                    };
                    items.push(item);
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom("list exceeds its limit"));
                }
                Ok(List(items))
            }
        }
        d.deserialize_seq(Items(PhantomData))
    }
}

pub(super) struct Address(pub [u8; 32]);

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = <&str>::deserialize(d)?;
        let hex = value
            .strip_prefix("0x")
            .ok_or_else(|| D::Error::custom("missing 0x"))?;
        if hex.len() != 64 || hex.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(D::Error::custom("expected 32 lowercase hex bytes"));
        }
        let mut bytes = [0; 32];
        hex::decode_to_slice(hex, &mut bytes).map_err(D::Error::custom)?;
        Ok(Self(bytes))
    }
}

impl<const MAX: usize> List<Address, MAX> {
    pub(super) fn addresses(self) -> Vec<[u8; 32]> {
        self.0.into_iter().map(|address| address.0).collect()
    }
}

/// Require a literal string, as for addresses and unsigned decimals.
pub(super) fn signer_set<'de, D: Deserializer<'de>>(d: D) -> Result<SignerSet, D::Error> {
    match <&str>::deserialize(d)? {
        "owner" => Ok(SignerSet::Owner),
        "both" => Ok(SignerSet::Both),
        "guardian" => Ok(SignerSet::Guardian),
        _ => Err(D::Error::custom("invalid signer set")),
    }
}

/// A wide unsigned integer cannot safely pass through a JS number.
pub(super) fn decimal<'de, T: FromStr, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    let value = <&str>::deserialize(d)?;
    if !value.bytes().all(|b| b.is_ascii_digit()) || (value.starts_with('0') && value.len() > 1) {
        return Err(D::Error::custom("noncanonical decimal"));
    }
    value
        .parse()
        .map_err(|_| D::Error::custom("unsigned integer out of range"))
}

/// Combine with `default`. Omission keeps a field. Only a nullable T may be cleared.
pub(super) fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
