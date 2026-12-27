//! MANAGE CHANNEL: opening and closing logical channels.
//!
//! Source: ISO/IEC 7816-4:2005 §7.1.2 (the command and Table 41) and §5.1.1.2 (logical channels),
//! read through the `primarysource` ISO collection on 2026-12-25; later editions were not read.
//! Nothing here transmits a command or remembers which channels are open: the record is in
//! `apdu-exchange`.

use core::fmt;

use crate::{Class, Command, Response, StatusClass, StatusWord};

/// INS of MANAGE CHANNEL, `70`.
///
/// Source: ISO/IEC 7816-4:2005 §7.1.2 (Table 41).
pub const MANAGE_CHANNEL_INS: u8 = 0x70;

/// The highest logical channel number; "the greater numbers are reserved for future use".
///
/// Source: ISO/IEC 7816-4:2005 §7.1.2, §5.1.1 (Table 3: four plus at most fifteen).
pub const MAX_CHANNEL: u8 = 19;

/// P1 of the open function: bit 8 clear.
const P1_OPEN: u8 = 0x00;
/// P1 of the close function: bit 8 set.
const P1_CLOSE: u8 = 0x80;

/// Why a MANAGE CHANNEL command could not be built, or the answer to an open could not be read.
///
/// Every variant is a distinct condition; none is a catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// The channel number is not 1 to 19. Zero is the basic channel, which "cannot be closed" and
    /// is not opened.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.2.
    Number(u8),
    /// The class byte is not interindustry, the only class in which logical channels are defined.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
    Class {
        /// The class byte supplied.
        cla: u8,
    },
    /// [`ManageChannel::CloseClaChannel`] with a class byte that names the basic channel.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2 (with P2 `00` the channel numbered in CLA, "a non-zero
    /// channel number", is closed).
    BasicChannelInClass {
        /// The class byte supplied.
        cla: u8,
    },
    /// The open function was answered with a status that does not say the process was completed.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2 ("When completed"), §5.1.3 (Figure 1).
    NotCompleted(StatusWord),
    /// The response data field of a card-assigned open is not a single byte.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2.
    Length(usize),
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Number(n) => write!(f, "channel number {n} is outside 1..={MAX_CHANNEL}"),
            Self::Class { cla } => write!(f, "class {cla:02X} has no logical channel"),
            Self::BasicChannelInClass { cla } => {
                write!(
                    f,
                    "class {cla:02X} names the basic channel, which cannot be closed"
                )
            }
            Self::NotCompleted(sw) => {
                write!(f, "MANAGE CHANNEL not completed: {:04X}", sw.0)
            }
            Self::Length(len) => write!(f, "channel number field of {len} bytes, expected 1"),
        }
    }
}

impl core::error::Error for ChannelError {}

/// The five forms of MANAGE CHANNEL, by P1 and P2.
///
/// Source: ISO/IEC 7816-4:2005 §7.1.2 (Table 41: P1-P2 `0000`, `0001` to `0013`, `8000`, `8001` to
/// `8013`; "any other value of P1-P2 is reserved for future use").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManageChannel {
    /// `0000`: open a channel whose number the card assigns and returns (Le `01`).
    OpenAssigned,
    /// `00nn`: open channel `nn`, 1 to 19 (no Le).
    Open(u8),
    /// `8000`: close the channel numbered in CLA, which is not the basic one (no Le).
    CloseClaChannel,
    /// `80nn`: close channel `nn`, 1 to 19 (no Le). The standard warns that the card may abort it
    /// when CLA names neither the basic channel nor channel `nn`.
    Close(u8),
}

impl ManageChannel {
    /// The form P1 and P2 encode, or `None` for a reserved value.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2 (Table 41).
    #[must_use]
    pub const fn from_p1_p2(p1: u8, p2: u8) -> Option<Self> {
        match (p1, p2) {
            (P1_OPEN, 0) => Some(Self::OpenAssigned),
            (P1_OPEN, 1..=MAX_CHANNEL) => Some(Self::Open(p2)),
            (P1_CLOSE, 0) => Some(Self::CloseClaChannel),
            (P1_CLOSE, 1..=MAX_CHANNEL) => Some(Self::Close(p2)),
            _ => None,
        }
    }

    /// The command APDU, sent with class byte `cla`, whose channel number is the channel the
    /// command is issued on. A card opening a channel from a non-basic one makes the current DF of
    /// that channel current on the new one, and from the basic channel selects the MF or a default
    /// application DF.
    ///
    /// The class byte is carried as given; secure messaging and chaining bits are not looked at.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2.
    ///
    /// # Errors
    ///
    /// [`ChannelError::Number`], [`ChannelError::Class`] or
    /// [`ChannelError::BasicChannelInClass`].
    pub const fn command(self, cla: u8) -> Result<Command<'static>, ChannelError> {
        let Some(issuer) = Class::decode(cla).channel() else {
            return Err(ChannelError::Class { cla });
        };
        let (p1, p2) = match self {
            Self::OpenAssigned => (P1_OPEN, 0),
            Self::CloseClaChannel => {
                if issuer == 0 {
                    return Err(ChannelError::BasicChannelInClass { cla });
                }
                (P1_CLOSE, 0)
            }
            Self::Open(n) | Self::Close(n) => {
                if n == 0 || n > MAX_CHANNEL {
                    return Err(ChannelError::Number(n));
                }
                (
                    if matches!(self, Self::Open(_)) {
                        P1_OPEN
                    } else {
                        P1_CLOSE
                    },
                    n,
                )
            }
        };
        let command = Command::new(cla, MANAGE_CHANNEL_INS, p1, p2);
        Ok(match self {
            Self::OpenAssigned => command.with_le(1),
            _ => command,
        })
    }
}

/// Whether a status says the process was completed: `9000` or `61xx` (normal processing), `62xx` or
/// `63xx` (warning processing). Values from `64` to `6F` are aborted processes; the meaning of a
/// proprietary status is not the standard's, and it is not taken for completion here.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3 (Figure 1).
#[must_use]
pub const fn is_completed(status: StatusWord) -> bool {
    matches!(
        status.class(),
        StatusClass::Success
            | StatusClass::MoreData { .. }
            | StatusClass::Warning { .. }
            | StatusClass::Counter { .. }
    )
}

/// The channel number the card assigned in its answer to [`ManageChannel::OpenAssigned`].
///
/// Source: ISO/IEC 7816-4:2005 §7.1.2 ("a single byte for encoding a non-zero channel number
/// assigned by the card from '01' to '13'").
///
/// # Errors
///
/// [`ChannelError::NotCompleted`], [`ChannelError::Length`] or [`ChannelError::Number`].
pub const fn assigned_channel(response: &Response<'_>) -> Result<u8, ChannelError> {
    if !is_completed(response.status) {
        return Err(ChannelError::NotCompleted(response.status));
    }
    match response.data {
        [n @ 1..=MAX_CHANNEL] => Ok(*n),
        [n] => Err(ChannelError::Number(*n)),
        data => Err(ChannelError::Length(data.len())),
    }
}
