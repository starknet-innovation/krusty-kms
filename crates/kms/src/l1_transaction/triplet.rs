//! A delay, and the triplet that says who signs an action and how long it
//! waits.

use super::codec::{malformed, Reader};
use krusty_kms_common::Result;

/// A wait, one of the twelve the network knows. A later one compares
/// greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
#[repr(u8)]
#[allow(missing_docs)]
pub enum L1Delay {
    Zero = 0,
    TenMinutes = 1,
    ThirtyMinutes = 2,
    TwoHours = 3,
    SixHours = 4,
    OneDay = 5,
    TwoDays = 6,
    FourDays = 7,
    OneWeek = 8,
    TwoWeeks = 9,
    FourWeeks = 10,
    EightWeeks = 11,
}

impl L1Delay {
    /// Every delay, in the order of its tag.
    pub(super) const ALL: [Self; 12] = [
        Self::Zero,
        Self::TenMinutes,
        Self::ThirtyMinutes,
        Self::TwoHours,
        Self::SixHours,
        Self::OneDay,
        Self::TwoDays,
        Self::FourDays,
        Self::OneWeek,
        Self::TwoWeeks,
        Self::FourWeeks,
        Self::EightWeeks,
    ];

    /// The byte that names the delay on the wire.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// The delay a wire tag names, or `None` for a tag no delay has.
    pub fn from_tag(tag: u8) -> Option<Self> {
        Self::ALL.get(usize::from(tag)).copied()
    }

    /// The delay in seconds.
    pub const fn seconds(self) -> u64 {
        match self {
            Self::Zero => 0,
            Self::TenMinutes => 600,
            Self::ThirtyMinutes => 1_800,
            Self::TwoHours => 7_200,
            Self::SixHours => 21_600,
            Self::OneDay => 86_400,
            Self::TwoDays => 172_800,
            Self::FourDays => 345_600,
            Self::OneWeek => 604_800,
            Self::TwoWeeks => 1_209_600,
            Self::FourWeeks => 2_419_200,
            Self::EightWeeks => 4_838_400,
        }
    }

    /// Whether a transfer triplet may wait this long: a week at most.
    pub fn is_transfer_delay(self) -> bool {
        self <= Self::OneWeek
    }

    /// Whether an alert may carry this level: zero, which clears the alert,
    /// or two hours to two weeks.
    pub fn is_alert_level(self) -> bool {
        self == Self::Zero || (Self::TwoHours..=Self::TwoWeeks).contains(&self)
    }

    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let tag = reader.u8()?;
        Self::from_tag(tag).ok_or_else(|| malformed(format!("delay byte {tag}")))
    }
}

/// One way to authorize an action: who signs it and how long it then waits.
/// A policy lists up to six for transfers and up to six for policy changes,
/// and a transaction names the one it uses by its position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct L1Triplet {
    /// Whether the account's guardian signs too.
    pub guardian_required: bool,
    /// How many of the account's keys sign: exactly this many. Zero leaves
    /// the action to the guardian alone.
    pub owner_threshold: u8,
    /// How long the action waits, before any watcher's alert lengthens it.
    pub delay: L1Delay,
}

impl L1Triplet {
    /// The one triplet of an account that has set no policy: one key, no
    /// guardian, no wait.
    pub const INITIAL: Self = Self {
        guardian_required: false,
        owner_threshold: 1,
        delay: L1Delay::Zero,
    };

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[
            u8::from(self.guardian_required),
            self.owner_threshold,
            self.delay.tag(),
        ]);
    }

    pub(super) fn read(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            guardian_required: reader.flag("guardian required")?,
            owner_threshold: reader.u8()?,
            delay: L1Delay::read(reader)?,
        })
    }
}
