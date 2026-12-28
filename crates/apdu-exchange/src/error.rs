//! The error type of the crate.

use core::fmt;

use crate::OpenRefused;

/// Why an [`exchange`](crate::exchange) failed. `E` is the transport's own error type.
///
/// A card status other than `9000` is NOT an error: it comes back in the
/// [`Response`](apdu_core::Response). These are conditions in which no final status exists.
///
/// Every variant is a distinct condition; none is a catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// The transport failed; its error is carried through unchanged.
    Transport(E),
    /// `apdu-core` could not encode the command or parse a response: Le out of range for every
    /// form the transport allows, data too long, a buffer too small, or a response shorter than
    /// two bytes.
    ///
    /// Source: SP 800-73-5 Part 2 §3.1.2 (a response ends in `SW1-SW2`); ISO/IEC 7816-4:2005 §5.1
    /// for the length limits.
    Apdu(apdu_core::Error),
    /// The encoded command is larger than [`Capabilities::max_command`](crate::Capabilities).
    ///
    /// Source: CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`).
    CommandTooLarge {
        /// Bytes the command needs.
        needed: usize,
        /// The transport's limit.
        max: usize,
    },
    /// The data needs a chain and the [`Policy`](crate::Policy) says
    /// [`Chaining::Never`](crate::Chaining::Never). Nothing was sent.
    ///
    /// Source: SP 800-73-5 Part 2 Table 2 (only some commands support chaining).
    ChainingNotAllowed {
        /// Length of the command data.
        data_len: usize,
    },
    /// The class byte refers to a logical channel that [`Policy::channels`](crate::Policy::channels)
    /// does not allow. Nothing was sent.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
    LogicalChannelNotAllowed {
        /// The channel number in the class byte.
        channel: u8,
    },
    /// [`exchange_tracked`](crate::exchange_tracked) was given a command on a logical channel that
    /// its [`LogicalChannels`](crate::LogicalChannels) does not record as open. Nothing was sent.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
    ChannelNotOpen {
        /// The channel number in the class byte.
        channel: u8,
    },
    /// [`exchange_tracked`](crate::exchange_tracked) was given a command that would open a logical
    /// channel in a way the card does not state it takes. Nothing was sent.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §8.1.1.2.7.
    ChannelOpenRefused(OpenRefused),
    /// The caller's output buffer cannot hold the response data received so far plus the next
    /// piece. Data already copied stays in the buffer.
    OutputFull {
        /// Length of the output buffer.
        capacity: usize,
    },
    /// The card was still answering `61xx` after the policy's GET RESPONSE limit.
    ///
    /// Source: SP 800-73-5 Part 2 Appendix A.4.1 and §4.2.6 (GET RESPONSE repeats while `61xx`);
    /// the bound is this crate's.
    GetResponseLimit {
        /// The limit that was reached.
        limit: usize,
    },
    /// The card answered `6Cxx` again to the resent command. Not retried a second time.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3 says the same command "may" be re-issued after `6Cxx` and is silent on a
    /// second `6Cxx`; the single retry is this crate's.
    RepeatedWrongLe {
        /// SW2 of the second `6Cxx`.
        sw2: u8,
    },
    /// The transport reported more received bytes than the buffer it was given.
    TransportLength {
        /// The count the transport returned.
        reported: usize,
        /// The length of the response buffer it was given.
        capacity: usize,
    },
}

impl<E> From<apdu_core::Error> for Error<E> {
    fn from(e: apdu_core::Error) -> Self {
        Self::Apdu(e)
    }
}

impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Apdu(e) => write!(f, "APDU error: {e}"),
            Self::CommandTooLarge { needed, max } => {
                write!(f, "command of {needed} bytes exceeds the transport's {max}")
            }
            Self::ChainingNotAllowed { data_len } => {
                write!(
                    f,
                    "{data_len} data bytes need chaining, which the policy forbids"
                )
            }
            Self::LogicalChannelNotAllowed { channel } => {
                write!(f, "logical channel {channel} is not allowed for this card")
            }
            Self::ChannelNotOpen { channel } => {
                write!(f, "logical channel {channel} is not open")
            }
            Self::ChannelOpenRefused(why) => write!(f, "channel not opened: {why}"),
            Self::OutputFull { capacity } => {
                write!(f, "output buffer of {capacity} bytes is full")
            }
            Self::GetResponseLimit { limit } => {
                write!(f, "still 61xx after {limit} GET RESPONSE commands")
            }
            Self::RepeatedWrongLe { sw2 } => {
                write!(f, "6C{sw2:02X} again after resending with the corrected Le")
            }
            Self::TransportLength { reported, capacity } => {
                write!(
                    f,
                    "transport reported {reported} bytes into a {capacity}-byte buffer"
                )
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Apdu(e) => Some(e),
            _ => None,
        }
    }
}
