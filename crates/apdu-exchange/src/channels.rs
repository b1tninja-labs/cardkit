//! An opt-in record of which logical channels are open.
//!
//! Nothing uses it unless the caller does: [`exchange`](crate::exchange) and
//! [`t0_driver`](crate::t0_driver) keep no state between commands and do not refuse a channel for
//! not being open. A caller that wants the refusal either calls [`exchange_tracked`], or, for a
//! driver of its own, calls [`LogicalChannels::check`] before a command and
//! [`LogicalChannels::record`] with its final response.
//!
//! A record made from the card's third software function table ([`LogicalChannels::from_sources`])
//! also refuses, by [`LogicalChannels::check_opening`], an opening the card does not state it takes.
//!
//! Source: ISO/IEC 7816-4:2005 §5.1.1.2 (the basic channel is permanently available; any other
//! "shall be opened by completion of" a SELECT whose CLA encodes a channel not yet in use or of a
//! MANAGE CHANNEL with the open function, and can be closed by a MANAGE CHANNEL with the close
//! function), §7.1.1 and §7.1.2. Later editions were not read.

use apdu_core::{
    CardCapabilities, Class, Command, Instruction, MANAGE_CHANNEL_INS, MAX_CHANNEL, ManageChannel,
    MaxChannels, Response, assigned_channel, is_completed,
};

use crate::exchange::exchange_noting;
use crate::{Buffers, Error, Policy, Transmit};

/// A command was refused because its class byte names a channel that is not recorded open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelNotOpen {
    /// The channel number in the class byte.
    pub channel: u8,
}

impl core::fmt::Display for ChannelNotOpen {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "logical channel {} is not open", self.channel)
    }
}

impl core::error::Error for ChannelNotOpen {}

/// A command that would open a logical channel was refused because of what the card states.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.2, §8.1.1.2.7 (Table 88). The standard names no
/// refusal by the interface device: refusing is this crate's reading of the card's statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRefused {
    /// The card indicates four channels or fewer, so only the first interindustry class bytes
    /// apply, and they cannot name this channel.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §5.1.1 (Table 2: channels 0 to 3).
    OutsideFirstInterindustry {
        /// The channel that would have been opened.
        channel: u8,
    },
    /// As many channels are recorded open, the basic one included, as the card indicates are
    /// available.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §8.1.1.2.7 (Table 88).
    Full {
        /// The number of channels the card indicates.
        maximum: u8,
    },
    /// MANAGE CHANNEL asked the card to assign a number, and the card does not state assignment
    /// by the card.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2, §8.1.1.2.7 (Table 88, bit 5).
    NotAssignedByCard,
    /// MANAGE CHANNEL supplied a number, and the card does not state assignment by the interface
    /// device.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2, §8.1.1.2.7 (Table 88, bit 4).
    NotAssignedByInterfaceDevice {
        /// The number supplied.
        channel: u8,
    },
}

impl core::fmt::Display for OpenRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::OutsideFirstInterindustry { channel } => write!(
                f,
                "logical channel {channel} is above 3 on a card with four channels or fewer"
            ),
            Self::Full { maximum } => {
                write!(f, "all {maximum} channels the card indicates are open")
            }
            Self::NotAssignedByCard => {
                write!(f, "the card does not state that it assigns channel numbers")
            }
            Self::NotAssignedByInterfaceDevice { channel } => write!(
                f,
                "the card does not state that it takes the channel number {channel}"
            ),
        }
    }
}

impl core::error::Error for OpenRefused {}

/// What one third software function table says about opening channels.
#[derive(Clone, Copy)]
struct Stated {
    maximum: u8,
    by_card: bool,
    by_interface_device: bool,
}

/// All the channels of the standard, 0 to 19: no limit of the card's.
const EVERY_CHANNEL: u8 = MAX_CHANNEL + 1;

/// Reads a table: "no logical channel" is the basic channel alone, "eight or more" is no limit.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7 (Table 88).
const fn stated(card: CardCapabilities) -> Stated {
    let assignment = card.channel_assignment();
    let maximum = if assignment.no_logical_channel() {
        1
    } else {
        match card.max_channels() {
            MaxChannels::UpTo(n) => n,
            MaxChannels::EightOrMore => EVERY_CHANNEL,
        }
    };
    Stated {
        maximum,
        by_card: assignment.by_card,
        by_interface_device: assignment.by_interface_device,
    }
}

/// Which of the channels 0 to 19 are open, as far as the commands recorded so far show.
///
/// The record follows completed commands only ([`is_completed`]). A command that failed in the
/// transport, or was answered by an error, changes nothing, although after a transport failure the
/// card may have acted on it: the caller then knows better, with [`mark_open`](Self::mark_open) and
/// [`mark_closed`](Self::mark_closed). One record is for one card from one Answer-to-Reset.
///
/// A record from [`new`](Self::new) knows nothing of the card. One from
/// [`from_sources`](Self::from_sources) or [`for_card`](Self::for_card) also keeps what the card
/// states, for [`check_opening`](Self::check_opening).
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogicalChannels {
    /// Bit `n` set: channel `n` is open. Bit 0 is always set.
    open: u32,
    /// The channels available, the basic one included.
    maximum: u8,
    /// The card may be asked to assign a number.
    by_card: bool,
    /// The card may be given a number by MANAGE CHANNEL.
    by_interface_device: bool,
}

impl LogicalChannels {
    /// The basic channel only.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1 (after the Answer-to-Reset selection is through
    /// the basic channel).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            open: 1,
            maximum: EVERY_CHANNEL,
            by_card: true,
            by_interface_device: true,
        }
    }

    /// The basic channel only, held to the third software function table of the card's
    /// historical bytes, with no EF.ATR: [`from_sources`](Self::from_sources) says how.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §8.1.1.2.7 (Table 88).
    #[must_use]
    pub const fn for_card(card: CardCapabilities) -> Self {
        Self::from_sources(Some(card), None)
    }

    /// The basic channel only, held to what the card states in the third software function table
    /// of its historical bytes, of its EF.ATR, or both; `None` for a place that has none.
    ///
    /// With neither, the standard's default: the basic channel only. With both, an opening is
    /// refused only where neither table allows it (the larger number, either assignment), the
    /// standard giving no place precedence.
    ///
    /// The number of channels bounds how many are open at once, not which numbers they have,
    /// except that with four or fewer only the numbers 0 to 3 can be named. "Eight or more"
    /// bounds nothing.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §8.1.1.2.7 (Table 88).
    #[must_use]
    pub const fn from_sources(
        historical: Option<CardCapabilities>,
        ef_atr: Option<CardCapabilities>,
    ) -> Self {
        let (first, second) = match (historical, ef_atr) {
            (Some(a), Some(b)) => (a, b),
            (Some(a), None) | (None, Some(a)) => (a, a),
            (None, None) => {
                let none = CardCapabilities { third_table: 0 };
                (none, none)
            }
        };
        let (a, b) = (stated(first), stated(second));
        Self {
            open: 1,
            maximum: if a.maximum > b.maximum {
                a.maximum
            } else {
                b.maximum
            },
            by_card: a.by_card || b.by_card,
            by_interface_device: a.by_interface_device || b.by_interface_device,
        }
    }

    /// Whether `channel` is recorded open. A number above 19 is never open.
    #[must_use]
    pub const fn is_open(&self, channel: u8) -> bool {
        channel <= MAX_CHANNEL && self.open & (1 << channel) != 0
    }

    /// Records `channel` as open, for a channel opened in a way the record did not see. A number
    /// above 19 is ignored.
    pub const fn mark_open(&mut self, channel: u8) {
        if channel <= MAX_CHANNEL {
            self.open |= 1 << channel;
        }
    }

    /// Records `channel` as closed. The basic channel "cannot be closed" and is ignored, as is a
    /// number above 19.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
    pub const fn mark_closed(&mut self, channel: u8) {
        if channel >= 1 && channel <= MAX_CHANNEL {
            self.open &= !(1 << channel);
        }
    }

    /// Back to the basic channel only, for the caller to use after a reset or deactivation. That a
    /// reset closes the other channels is this crate's assumption: the clauses read do not say it.
    /// What the record holds of the card's statements is kept; for another Answer-to-Reset that
    /// states something else, make a new record.
    pub const fn reset(&mut self) {
        self.open = 1;
    }

    /// Whether `command` may be sent: its class byte names no channel (not interindustry) or an
    /// open one, or it is a SELECT, which opens the channel it names.
    ///
    /// This refuses nothing by P1 and P2 of MANAGE CHANNEL: what a card does on closing a channel
    /// that is not open, or opening one that is, is not stated. A command carried inside another
    /// (ENVELOPE, secure messaging) is judged by the class byte and INS of the outer one.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.1 ("opens the logical channel numbered in CLA
    /// ... if not yet opened").
    ///
    /// # Errors
    ///
    /// [`ChannelNotOpen`].
    pub const fn check(&self, command: &Command<'_>) -> Result<(), ChannelNotOpen> {
        match Class::decode(command.cla).channel() {
            Some(channel) if !self.is_open(channel) && !is_select(command.ins) => {
                Err(ChannelNotOpen { channel })
            }
            _ => Ok(()),
        }
    }

    /// Whether `command` would open a channel in a way the card does not state it takes. A record
    /// from [`new`](Self::new) refuses nothing here. A caller with a driver of its own calls this
    /// beside [`check`](Self::check); [`exchange_tracked`] calls both.
    ///
    /// * MANAGE CHANNEL with the open function and SELECT on a channel not recorded open would
    ///   open one. Such an opening is refused for a number above 3 on a card with four channels or
    ///   fewer, and when as many channels are open as the card indicates.
    /// * MANAGE CHANNEL is also refused for the assignment, by the card or by the interface
    ///   device, that the card does not state. SELECT is not held to the assignment bits, which
    ///   the standard ties to MANAGE CHANNEL.
    ///
    /// Other commands, and classes that are not interindustry, are never refused. A command
    /// carried inside another is not seen. The count is that of the record: after a close the
    /// record did not see, [`mark_closed`](Self::mark_closed) is the caller's.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.1, §7.1.2, §8.1.1.2.7 (Table 88).
    ///
    /// # Errors
    ///
    /// [`OpenRefused`].
    pub const fn check_opening(&self, command: &Command<'_>) -> Result<(), OpenRefused> {
        let Some(channel) = Class::decode(command.cla).channel() else {
            return Ok(());
        };
        if is_select(command.ins) {
            return self.may_open(channel);
        }
        if command.ins != MANAGE_CHANNEL_INS {
            return Ok(());
        }
        match ManageChannel::from_p1_p2(command.p1, command.p2) {
            Some(ManageChannel::OpenAssigned) => {
                if self.is_full() {
                    Err(OpenRefused::Full {
                        maximum: self.maximum,
                    })
                } else if self.by_card {
                    Ok(())
                } else {
                    Err(OpenRefused::NotAssignedByCard)
                }
            }
            Some(ManageChannel::Open(n)) => match self.may_open(n) {
                Ok(()) if !self.by_interface_device => {
                    Err(OpenRefused::NotAssignedByInterfaceDevice { channel: n })
                }
                result => result,
            },
            _ => Ok(()),
        }
    }

    /// Whether channel `number` may become open: it already is, or the card has room for it.
    const fn may_open(self, number: u8) -> Result<(), OpenRefused> {
        if self.is_open(number) {
            Ok(())
        } else if self.maximum <= 4 && number > 3 {
            Err(OpenRefused::OutsideFirstInterindustry { channel: number })
        } else if self.is_full() {
            Err(OpenRefused::Full {
                maximum: self.maximum,
            })
        } else {
            Ok(())
        }
    }

    /// Whether the card's number of channels is used up. With no limit of the card's this is never
    /// so, not even with all twenty open: what then happens is the card's to answer.
    const fn is_full(self) -> bool {
        self.maximum < EVERY_CHANNEL && self.open.count_ones() >= self.maximum as u32
    }

    /// Takes in the response to `command`: its data after any GET RESPONSE, and the status the card
    /// gave the command itself (`61xx` included, which says the process was completed).
    ///
    /// Call it only when the whole command reached the card. A chain or ENVELOPE string that stops
    /// early reports the status of an earlier piece, and a `62xx` or `63xx` there would be taken for
    /// the completion of a command that was never sent: [`exchange_tracked`] knows the difference,
    /// a response from [`exchange`](crate::exchange) or [`t0_driver`](crate::t0_driver) does not say.
    ///
    /// * A completed SELECT opens the channel in its CLA, unless the chaining bit says the command
    ///   is not finished.
    /// * A completed MANAGE CHANNEL opens or closes the channel named by P1-P2, CLA or, for a
    ///   card-assigned open, the response data byte. If that byte cannot be read
    ///   ([`assigned_channel`] says why, for instance under secure messaging) nothing is recorded
    ///   and [`mark_open`](Self::mark_open) is the caller's.
    /// * Any other command, a status that is not a completion, and a class byte that is not
    ///   interindustry change nothing.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.3 (Figure 1), §7.1.1, §7.1.2.
    pub fn record(&mut self, command: &Command<'_>, response: &Response<'_>) {
        let class = Class::decode(command.cla);
        let Some(channel) = class.channel() else {
            return;
        };
        if class.chaining() == Some(true) || !is_completed(response.status) {
            return;
        }
        if is_select(command.ins) {
            self.mark_open(channel);
        } else if command.ins == MANAGE_CHANNEL_INS {
            match ManageChannel::from_p1_p2(command.p1, command.p2) {
                Some(ManageChannel::OpenAssigned) => {
                    if let Ok(assigned) = assigned_channel(response) {
                        self.mark_open(assigned);
                    }
                }
                Some(ManageChannel::Open(n)) => self.mark_open(n),
                Some(ManageChannel::CloseClaChannel) => self.mark_closed(channel),
                Some(ManageChannel::Close(n)) => self.mark_closed(n),
                None => {}
            }
        }
    }
}

impl Default for LogicalChannels {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `ins` is SELECT, `A4`.
const fn is_select(ins: u8) -> bool {
    matches!(Instruction::from_ins(ins), Some(Instruction::Select))
}

/// [`exchange`](crate::exchange) behind [`LogicalChannels::check`] and
/// [`LogicalChannels::check_opening`], recording what the card answered.
///
/// The record takes the status of the command itself: that of the only command, or of the last
/// piece of a chain or ENVELOPE string. Nothing is recorded when an earlier piece ended the split.
/// Once that status says the process was completed, a later GET RESPONSE that answers an error or
/// fails does not undo it (§5.1.3), so the record can change although an [`Error`] is returned.
/// The number of a card-assigned open is in the response data: after an error, or if `out` cannot
/// hold it, it is not recorded although the card may have opened the channel.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §5.1.3; the rest is [`exchange`](crate::exchange)'s.
///
/// # Errors
///
/// [`Error::ChannelNotOpen`] or [`Error::ChannelOpenRefused`] with nothing sent, else what [`exchange`](crate::exchange) returns.
pub fn exchange_tracked<'o, T: Transmit>(
    channels: &mut LogicalChannels,
    transport: &mut T,
    command: &Command<'_>,
    policy: &Policy,
    buffers: Buffers<'_>,
    out: &'o mut [u8],
) -> Result<Response<'o>, Error<T::Error>> {
    channels
        .check(command)
        .map_err(|ChannelNotOpen { channel }| Error::ChannelNotOpen { channel })?;
    channels
        .check_opening(command)
        .map_err(Error::ChannelOpenRefused)?;
    let mut answered = None;
    let result = exchange_noting(transport, command, policy, buffers, out, &mut answered);
    if let Some(status) = answered {
        let data = result.as_ref().map_or(&[][..], |response| response.data);
        channels.record(command, &Response { data, status });
    }
    result
}
