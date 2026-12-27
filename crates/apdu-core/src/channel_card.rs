//! The card side of logical channels: which channels are open, what each one keeps, and MANAGE
//! CHANNEL.
//!
//! The table is generic: what a channel keeps (the selected application, its security status) is the
//! card application's type `T`. Nothing here reads or writes a response APDU. The host side of the
//! same clauses is `apdu-exchange`'s record of open channels.
//!
//! Source: ISO/IEC 7816-4:2005 §5.1.1.2 and §7.1.2, read through the `primarysource` ISO collection
//! on 2026-12-27; later editions were not read. Where those clauses give no status word, the choice
//! made here is listed in this crate's `ROADMAP.md`.

use crate::{Class, Command, MAX_CHANNEL, ManageChannel, SecureMessaging, StatusWord, is_chaining};

/// `6200`: warning, state of non-volatile memory unchanged, no information. Answered to a close of a
/// channel that is not open. ISO/IEC 7816-4:2005 §5.1.3 (Table 6), §7.1.2 (Table 41 lists it).
const NOT_OPEN_WARNING: StatusWord = StatusWord(0x6200);
/// `6700`: wrong length. ISO/IEC 7816-4:2005 §5.1.3 (Table 5).
const WRONG_LENGTH: StatusWord = StatusWord(0x6700);
/// `6881`: logical channel not supported. ISO/IEC 7816-4:2005 §5.1.3 (Table 6), §7.1.2.
const CHANNEL_NOT_SUPPORTED: StatusWord = StatusWord(0x6881);
/// `6884`: command chaining not supported. ISO/IEC 7816-4:2005 §5.1.1.1.
const CHAINING_NOT_SUPPORTED: StatusWord = StatusWord(0x6884);
/// `6985`: conditions of use not satisfied. ISO/IEC 7816-4:2005 §5.1.3 (Table 6).
const CONDITIONS_NOT_SATISFIED: StatusWord = StatusWord(0x6985);
/// `6A81`: function not supported. ISO/IEC 7816-4:2005 §5.1.3 (Table 6), §7.1.2 (Table 41).
const FUNCTION_NOT_SUPPORTED: StatusWord = StatusWord(0x6A81);
/// `6A86`: incorrect P1-P2. ISO/IEC 7816-4:2005 §5.1.3 (Table 6).
const INCORRECT_P1_P2: StatusWord = StatusWord(0x6A86);
/// `6C01`: wrong Le field, one byte is available. ISO/IEC 7816-4:2005 §5.1.3.
const ONE_BYTE_AVAILABLE: StatusWord = StatusWord(0x6C01);
/// `6E00`: class not supported. ISO/IEC 7816-4:2005 §5.1.3 (Table 5).
const CLASS_NOT_SUPPORTED: StatusWord = StatusWord(0x6E00);

/// The answer to a MANAGE CHANNEL command that the card completed.
///
/// Source: ISO/IEC 7816-4:2005 §7.1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelAnswer {
    /// The number of a card-assigned open, the whole of the response data field; else `None`, and
    /// the response has no data field.
    pub assigned: Option<u8>,
    /// `9000`, or `6200` for a close of a channel that was not open.
    pub status: StatusWord,
}

/// The logical channels of a card with `N` of them, the basic channel included, `N` from 1 to 20.
/// Channel 0 is always open; each open channel holds a `T`.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2 (the basic channel "shall be permanently available"; "each
/// logical channel has its own security status").
#[derive(Clone, Copy, Debug)]
pub struct CardChannels<T, const N: usize> {
    slots: [Option<T>; N],
}

impl<T: Copy, const N: usize> CardChannels<T, N> {
    /// The basic channel open, holding `basic`, and no other.
    ///
    /// `N` outside 1 to 20 does not compile.
    #[must_use]
    pub const fn new(basic: T) -> Self {
        const { assert!(N >= 1 && N <= MAX_CHANNEL as usize + 1) };
        let mut slots = [None; N];
        slots[0] = Some(basic);
        Self { slots }
    }

    /// Whether `channel` is open.
    #[must_use]
    pub const fn is_open(&self, channel: u8) -> bool {
        (channel as usize) < N && self.slots[channel as usize].is_some()
    }

    /// What `channel` keeps, or `None` if it is not open.
    #[must_use]
    pub const fn get(&self, channel: u8) -> Option<&T> {
        if (channel as usize) < N {
            self.slots[channel as usize].as_ref()
        } else {
            None
        }
    }

    /// What `channel` keeps, to change it, or `None` if it is not open.
    pub fn get_mut(&mut self, channel: u8) -> Option<&mut T> {
        self.slots.get_mut(usize::from(channel))?.as_mut()
    }

    /// Whether a command whose class byte names `channel` may run. A command that `selects` (a
    /// SELECT) may name a channel that is not open: completing it opens the channel, which the
    /// caller then records with [`open_by_select`](Self::open_by_select).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.1.
    ///
    /// # Errors
    ///
    /// `6881` for a number the card does not have, and for a channel that is not open.
    pub const fn check(&self, channel: u8, selects: bool) -> Result<(), StatusWord> {
        if (channel as usize) < N && (selects || self.is_open(channel)) {
            Ok(())
        } else {
            Err(CHANNEL_NOT_SUPPORTED)
        }
    }

    /// Records that a SELECT on `channel` was completed: a channel that was not open is opened with
    /// `context`, an open one is left alone. Returns what the channel keeps, or `None` for a number
    /// the card does not have.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.1 ("opens the logical channel numbered in CLA ..., if not
    /// yet opened"), §5.1.1.2.
    pub fn open_by_select(&mut self, channel: u8, context: T) -> Option<&mut T> {
        let slot = self.slots.get_mut(usize::from(channel))?;
        Some(slot.get_or_insert(context))
    }

    /// Closes every channel but the basic one, which then holds `basic`: a card reset.
    pub fn reset(&mut self, basic: T) {
        *self = Self::new(basic);
    }

    /// MANAGE CHANNEL, the INS of which the caller has already matched. `open` makes what a new
    /// channel keeps: it is given `None` for an open issued on the basic channel, where the card
    /// selects its default, and what the issuing channel keeps otherwise, whose current DF becomes
    /// current on the new one. It decides what, if anything, of the security status goes along.
    ///
    /// The class byte must be interindustry. Its secure-messaging bits are not looked at: a card
    /// that does not do secure messaging refuses them before calling this.
    ///
    /// Nothing changes unless the answer is `Ok`.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.1.2 (Table 41), §5.1.1.2.
    ///
    /// # Errors
    ///
    /// The status word of the refusal: `6E00`, `6881`, `6884`, `6A86`, `6700`, `6C01`, `6A81` or
    /// `6985`.
    pub fn manage(
        &mut self,
        command: &Command<'_>,
        open: impl FnOnce(Option<&T>) -> T,
    ) -> Result<ChannelAnswer, StatusWord> {
        let issuer = Class::decode(command.cla)
            .channel()
            .ok_or(CLASS_NOT_SUPPORTED)?;
        self.check(issuer, false)?;
        if is_chaining(command.cla) {
            return Err(CHAINING_NOT_SUPPORTED);
        }
        let form = ManageChannel::from_p1_p2(command.p1, command.p2).ok_or(INCORRECT_P1_P2)?;
        if !command.data.is_empty() {
            return Err(WRONG_LENGTH);
        }
        match (form, command.le) {
            (ManageChannel::OpenAssigned, Some(1)) => {}
            (ManageChannel::OpenAssigned, Some(_)) => return Err(ONE_BYTE_AVAILABLE),
            (ManageChannel::OpenAssigned, None) | (_, Some(_)) => return Err(WRONG_LENGTH),
            (_, None) => {}
        }
        let done = ChannelAnswer {
            assigned: None,
            status: StatusWord::SUCCESS,
        };
        let number = match form {
            ManageChannel::OpenAssigned => (1..=MAX_CHANNEL)
                .take(N - 1)
                .find(|&n| !self.is_open(n))
                .ok_or(FUNCTION_NOT_SUPPORTED)?,
            ManageChannel::Open(n) => {
                if usize::from(n) >= N {
                    return Err(CHANNEL_NOT_SUPPORTED);
                }
                if self.is_open(n) {
                    return Err(INCORRECT_P1_P2);
                }
                n
            }
            ManageChannel::CloseClaChannel => {
                if issuer == 0 {
                    return Err(INCORRECT_P1_P2);
                }
                self.slots[usize::from(issuer)] = None;
                return Ok(done);
            }
            ManageChannel::Close(n) => {
                if usize::from(n) >= N {
                    return Err(CHANNEL_NOT_SUPPORTED);
                }
                // §7.1.2, the warning: the card may abort a close issued on a third channel.
                if issuer != 0 && issuer != n {
                    return Err(CONDITIONS_NOT_SATISFIED);
                }
                if !self.is_open(n) {
                    return Ok(ChannelAnswer {
                        assigned: None,
                        status: NOT_OPEN_WARNING,
                    });
                }
                self.slots[usize::from(n)] = None;
                return Ok(done);
            }
        };
        let context = open((issuer != 0).then(|| self.get(issuer)).flatten());
        self.slots[usize::from(number)] = Some(context);
        Ok(ChannelAnswer {
            assigned: matches!(form, ManageChannel::OpenAssigned).then_some(number),
            status: StatusWord::SUCCESS,
        })
    }
}

/// `cla` with its logical channel number taken out, in the first interindustry form: the class byte
/// the same command would have on the basic channel, chaining and secure-messaging indications kept.
/// A class byte outside the two interindustry ranges is returned as it is.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1, Tables 2 and 3.
#[must_use]
pub const fn on_basic_channel(cla: u8) -> u8 {
    let (Class::FirstInterindustry {
        chaining,
        secure_messaging,
        ..
    }
    | Class::FurtherInterindustry {
        chaining,
        secure_messaging,
        ..
    }) = Class::decode(cla)
    else {
        return cla;
    };
    let sm: u8 = match secure_messaging {
        SecureMessaging::None => 0,
        SecureMessaging::Proprietary => 0x04,
        SecureMessaging::HeaderNotProcessed => 0x08,
        SecureMessaging::HeaderAuthenticated => 0x0C,
    };
    ((chaining as u8) << 4) | sm
}

/// The logical channel bits (5 to 1) of the third software function table for a card with `channels`
/// channels, the basic one included: both assignment bits (a card using [`CardChannels`] takes a
/// number from either side), and the maximum, `111` from eight up. One channel or none is "no
/// logical channel", zero. The other bits of the table are the caller's.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 88; §5.1.1.2 (the card "shall indicate the maximum
/// number of available channels").
#[must_use]
#[allow(clippy::cast_possible_truncation)] // the arm bounds `channels` to 2..=7
pub const fn channel_capability_bits(channels: usize) -> u8 {
    match channels {
        0 | 1 => 0,
        2..=7 => 0x18 | (channels as u8 - 1),
        _ => 0x1F,
    }
}
