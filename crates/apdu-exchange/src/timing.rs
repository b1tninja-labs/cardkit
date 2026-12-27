//! The deadlines the engines leave to the caller, as pure functions of the Answer-to-Reset.
//!
//! The engines keep no clock ([`t1`](crate::t1), [`t0`](crate::t0), [`t0_driver`](crate::t0_driver)): the caller
//! measures and reports a time-out. These types hand it the *length* of each wait, as
//! [`ClockCycles`] (an exact fraction of CLK cycles, convert with
//! [`ClockCycles::nanos_ceil`](apdu_core::ClockCycles::nanos_ceil)); the formulas themselves are
//! `apdu_core::FiDi`'s. Nothing here reads a clock or allocates.
//!
//! Source: ISO/IEC 7816-3:2006 §10.2 (T=0), §11.2 and §11.4.3 (T=1).

use apdu_core::t1::Params;
use apdu_core::{ClockCycles, FiDi, TimingError};

/// `a` as a fraction compared with `b`: the larger of two durations.
fn longer(a: ClockCycles, b: ClockCycles) -> ClockCycles {
    // Cross-multiplication in u128 cannot overflow for u64 numerators and denominators.
    if u128::from(a.num) * u128::from(b.den) >= u128::from(b.num) * u128::from(a.den) {
        a
    } else {
        b
    }
}

/// The T=1 waits and guard times of one card in one set of transmission parameters.
///
/// Source: ISO/IEC 7816-3:2006 §11.2 (CGT, BGT), §11.4.3 (CWT, BWT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct T1Timing {
    /// The pair `Fi`, `Di` in force: it fixes the etu.
    pub etu: FiDi,
    /// `R = Fi / Di` of the guard time formula (the pair in force when T=15 is absent from the Answer-to-Reset;
    /// `TA1`'s pair when it is present), see `apdu_core::FiDi::guard_time`.
    pub ratio: FiDi,
    /// BWI and CWI from `TB` for T=1.
    pub params: Params,
    /// `N`, the extra guard time integer of `TC1`; 0 when absent.
    pub extra_guard_time: u8,
}

impl T1Timing {
    /// The block waiting time, `BWT = 11 etu + 2^BWI x 960 x Fd / f`: the longest the card may take to start its
    /// block after the last character of ours.
    ///
    /// # Errors
    ///
    /// [`TimingError::ReservedBwi`] for a BWI above 9 (the fields of `Params` are public).
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.3.
    pub const fn bwt(&self) -> Result<ClockCycles, TimingError> {
        self.etu.bwt(self.params.bwi)
    }

    /// The wait to arm after a [`Step::Send`](crate::t1::Step::Send): `bwt_multiplier` times BWT. The multiplier
    /// is 1 except after an S(WTX response), where it is the card's WTX request. It starts at the leading edge of
    /// the last character of the block just sent. A multiplier of 0 gives a zero wait: the standard gives no range
    /// and the engine passes it through unchecked.
    ///
    /// # Errors
    ///
    /// [`TimingError::ReservedBwi`], as for [`bwt`](Self::bwt).
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 3 ("an integer multiplier of the BWT value ... The time
    /// allocated starts at the leading edge of the last character of S(WTX response)"), §11.4.3.
    pub fn block_wait(&self, bwt_multiplier: u8) -> Result<ClockCycles, TimingError> {
        let bwt = self.bwt()?;
        Ok(ClockCycles {
            num: bwt.num * u64::from(bwt_multiplier),
            den: bwt.den,
        }
        .reduced())
    }

    /// The character waiting time, `CWT = (11 + 2^CWI) etu`: the longest between the leading edges of two
    /// characters of one block.
    ///
    /// # Errors
    ///
    /// [`TimingError::InvalidCwi`] above 15.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.3.
    pub const fn cwt(&self) -> Result<ClockCycles, TimingError> {
        self.etu.cwt(self.params.cwi)
    }

    /// The character guard time: the least delay between two characters in the same direction; `GT` of the extra
    /// guard time for `N` of 0 to 254, 11 etu for `N` = 255.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.2, §8.3 (`TC1`).
    #[must_use]
    pub const fn cgt(&self) -> ClockCycles {
        self.etu
            .t1_character_guard_time(self.ratio, self.extra_guard_time)
    }

    /// The block guard time, 22 etu: the least delay between the leading edges of two characters in opposite
    /// directions, so the least gap before the interface device sends after receiving, and the earliest a card
    /// block may start.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.2.
    #[must_use]
    pub const fn bgt(&self) -> ClockCycles {
        self.etu.bgt()
    }

    /// The silence after which a receiver that has lost synchronisation gets the right to transmit back: "greater
    /// than the larger of CWT or BGT". The caller reports it as [`Event::Timeout`](crate::t1::Event::Timeout).
    ///
    /// # Errors
    ///
    /// [`TimingError::InvalidCwi`], as for [`cwt`](Self::cwt).
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 6.1.
    pub fn loss_of_sync_silence(&self) -> Result<ClockCycles, TimingError> {
        Ok(longer(self.cwt()?, self.bgt()))
    }
}

/// The T=0 waits of one card in one set of transmission parameters.
///
/// Source: ISO/IEC 7816-3:2006 §10.2, §10.3.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct T0Timing {
    /// The pair in force: the default one, or the one a PPS agreed.
    pub etu: FiDi,
    /// The pair `TA1` indicates, whatever is in force. `WT` takes its `Fi` from here.
    pub indicated: FiDi,
    /// `R = Fi / Di` of the guard time formula, as for [`T1Timing::ratio`].
    pub ratio: FiDi,
    /// `WI` of `TC2`; 10 when `TC2` is absent (`apdu_core::Atr::waiting_integer`).
    pub wi: u8,
    /// `N`, the extra guard time integer of `TC1`; 0 when absent.
    pub extra_guard_time: u8,
}

impl T0Timing {
    /// The waiting time, `WT = WI x 960 x Fi / f`: the longest between the leading edges of two consecutive
    /// characters, one of which is sent by the card. The caller reports its expiry as an engine time-out.
    ///
    /// # Errors
    ///
    /// [`TimingError::ReservedWi`] for `WI` of `00`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.2.
    pub const fn wt(&self) -> Result<ClockCycles, TimingError> {
        self.indicated.t0_waiting_time(self.wi)
    }

    /// The guard time `GT = 12 etu + R x N / f` between characters sent by the interface device (the card uses no
    /// extra guard time); `N` = 255 is 12 etu.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3 (`TC1`), §10.2 ("with GT as specified in 8.3").
    #[must_use]
    pub const fn gt(&self) -> ClockCycles {
        self.etu.guard_time(self.ratio, self.extra_guard_time)
    }

    /// With `D` = 64, the least delay of 16 etu between the leading edge of the last received character and the
    /// leading edge of the character that starts a command; `None` for any other `D`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.2.
    #[must_use]
    pub const fn command_delay(&self) -> Option<ClockCycles> {
        self.etu.t0_command_delay_at_d64()
    }

    /// When a command is completed, counted from the leading edge of the character conveying SW2: 12 etu.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.3.4 ("By definition, the command is completed 12 etu after the leading
    /// edge of the character conveying SW2").
    #[must_use]
    pub const fn completion_after_sw2(&self) -> ClockCycles {
        self.etu.etus(12)
    }
}
