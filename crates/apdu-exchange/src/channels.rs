//! An opt-in record of which logical channels are open.
//!
//! Nothing uses it unless the caller does: [`exchange`](crate::exchange) and
//! [`t0_driver`](crate::t0_driver) keep no state between commands and do not refuse a channel for
//! not being open. A caller that wants the refusal either calls [`exchange_tracked`], or, for a
//! driver of its own, calls [`LogicalChannels::check`] before a command and
//! [`LogicalChannels::record`] with its final response.
//!
//! Source: ISO/IEC 7816-4:2005 §5.1.1.2 (the basic channel is permanently available; any other
//! "shall be opened by completion of" a SELECT whose CLA encodes a channel not yet in use or of a
//! MANAGE CHANNEL with the open function, and can be closed by a MANAGE CHANNEL with the close
//! function), §7.1.1 and §7.1.2. Later editions were not read.

use apdu_core::{
    Class, Command, Instruction, MANAGE_CHANNEL_INS, MAX_CHANNEL, ManageChannel, Response,
    assigned_channel, is_completed,
};

use crate::{Buffers, Error, Policy, Transmit, exchange};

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

/// Which of the channels 0 to 19 are open, as far as the commands recorded so far show.
///
/// The record follows completed commands only ([`is_completed`]). A command that failed in the
/// transport, or was answered by an error, changes nothing, although after a transport failure the
/// card may have acted on it: the caller then knows better, with [`mark_open`](Self::mark_open) and
/// [`mark_closed`](Self::mark_closed). One record is for one card from one Answer-to-Reset.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogicalChannels {
    /// Bit `n` set: channel `n` is open. Bit 0 is always set.
    open: u32,
}

impl LogicalChannels {
    /// The basic channel only.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1 (after the Answer-to-Reset selection is through
    /// the basic channel).
    #[must_use]
    pub const fn new() -> Self {
        Self { open: 1 }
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
    pub const fn reset(&mut self) {
        *self = Self::new();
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

    /// Takes in the final response to `command`, after any `61xx` and `6Cxx` handling.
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

/// [`exchange`] behind [`LogicalChannels::check`], recording the response.
///
/// `out` must take the whole response data: after [`Error::OutputFull`] or any other error nothing
/// is recorded, although the card may have acted (a card-assigned open needs one byte).
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2; the rest is [`exchange`]'s.
///
/// # Errors
///
/// [`Error::ChannelNotOpen`] with nothing sent, else what [`exchange`] returns.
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
    let response = exchange(transport, command, policy, buffers, out)?;
    channels.record(command, &response);
    Ok(response)
}
