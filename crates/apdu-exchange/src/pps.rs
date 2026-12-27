//! The interface device's side of the PPS exchange, sans-IO: ISO/IEC 7816-3:2006 §9.
//!
//! The frames and the rule for a successful exchange are [`apdu_core::Pps`]; this module runs the exchange one
//! character at a time (the length of the response is known only from its `PPS0`) and says what follows:
//! [`PpsStep::Proceed`] or [`PpsStep::Deactivate`]. §9.1 names no reset after a failed exchange.
//!
//! It does no I/O and keeps no clock. The caller's duties: the character frame and convention of §7.1, §7.2 and
//! `TS`, the guard time of §8.3 (12 etu in PPS when `TC1` is 255), the waiting time [`pps_waiting_time`] for each
//! character, and the error signal and repetition of §7.3 (mandatory for cards offering T=0, optional otherwise).

use core::fmt;

use apdu_core::{
    Atr, ClockCycles, ExchangeError, FiDi, FiDiError, MAX_PPS_LEN, Negotiated, PPSS, Pps, PpsError,
};

/// `WT` during the PPS exchange, in etu.
///
/// Source: ISO/IEC 7816-3:2006 §9.1.
pub const PPS_WAITING_TIME_ETU: u64 = 9_600;

/// [`PPS_WAITING_TIME_ETU`] in clock cycles: the default `Fd` and `Dd` apply until the exchange succeeds.
///
/// Source: ISO/IEC 7816-3:2006 §9.1, §6.3.1.
#[must_use]
pub const fn pps_waiting_time() -> ClockCycles {
    FiDi::DEFAULT.etus(PPS_WAITING_TIME_ETU)
}

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsEvent {
    /// Start the exchange.
    Start,
    /// A character of the card's response.
    Character(u8),
    /// A character arrived in error and was not recovered by repetition.
    Corrupt,
    /// `WT` passed without a character.
    Timeout,
}

/// What the interface device does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsStep {
    /// Send `tx[..len]`, the PPS request, then wait for the response.
    Send {
        /// Bytes of the request.
        len: usize,
    },
    /// Wait for the next character.
    Receive,
    /// The exchange succeeded: start the protocol and use the values given here.
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §9.3.
    Proceed(Negotiated),
    /// The exchange failed: deactivate (§6.4).
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.1.
    Deactivate(PpsFailure),
}

/// Which of the cases of §9.1 ended the exchange.
///
/// Source: ISO/IEC 7816-3:2006 §9.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsFailure {
    /// Overrun of `WT`.
    NoResponse,
    /// An erroneous response: a character in error.
    Corrupt,
    /// An erroneous response: not a PPS frame.
    Erroneous(PpsError),
    /// A well-formed response that does not meet §9.3.
    Unsuccessful(ExchangeError),
}

/// An event or an exchange that was refused; nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsExchangeError {
    /// [`PpsEvent::Start`] while the exchange is running.
    Busy,
    /// The exchange has not started or has ended.
    NoExchange,
    /// The card is in specific mode (`TA2` present): no PPS exchange.
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1.
    SpecificMode,
    /// The request proposes a type `T` the Answer-to-Reset does not offer, or `T=15`, which is not a
    /// transmission protocol.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.2.3.
    NotOffered {
        /// The type proposed.
        t: u8,
    },
    /// `PPS1` of the request holds a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3, §9.2.
    Pps1(FiDiError),
    /// The request has `PPS1` and `TA1` holds a reserved value, so the range `PPS1` must lie in is
    /// not known.
    ///
    /// Source: ISO/IEC 7816-3:2006 §8.3, §9.2.
    Ta1(FiDiError),
    /// `F` of `PPS1` is above `Fi`, or `D` of `PPS1` is above `Di`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.2.
    Pps1OutOfRange {
        /// The byte proposed.
        pps1: u8,
        /// `F` and `D` the card indicates, encoded as `TA1`.
        indicated: u8,
    },
    /// `tx` cannot hold the request.
    BufferTooSmall {
        /// Bytes of the request.
        needed: usize,
        /// Bytes of `tx`.
        available: usize,
    },
}

impl fmt::Display for PpsExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Busy => f.write_str("the PPS exchange is already running"),
            Self::NoExchange => f.write_str("no PPS exchange is running"),
            Self::SpecificMode => f.write_str("the card is in specific mode"),
            Self::NotOffered { t } => write!(f, "the card does not offer protocol T={t}"),
            Self::Pps1(e) => write!(f, "PPS1 of the request: {e}"),
            Self::Ta1(e) => write!(f, "TA1 of the card: {e}"),
            Self::Pps1OutOfRange { pps1, indicated } => write!(
                f,
                "PPS1 {pps1:#04x} is beyond what the card indicates ({indicated:#04x})"
            ),
            Self::BufferTooSmall { needed, available } => {
                write!(f, "PPS request of {needed} bytes does not fit {available}")
            }
        }
    }
}

impl core::error::Error for PpsExchangeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Ready,
    Receiving,
    Done,
}

/// One PPS exchange, which only the interface device starts (§9.1). See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct PpsExchange {
    request: Pps,
    response: [u8; MAX_PPS_LEN],
    received: usize,
    phase: Phase,
}

impl PpsExchange {
    /// An exchange proposing `request`. Whether the card may be sent one is the caller's to know; see
    /// [`PpsExchange::for_atr`].
    #[must_use]
    pub const fn new(request: Pps) -> Self {
        Self {
            request,
            response: [0; MAX_PPS_LEN],
            received: 0,
            phase: Phase::Ready,
        }
    }

    /// As [`PpsExchange::new`], refused when the card's Answer-to-Reset does not allow `request`.
    ///
    /// The type proposed must be one the card offers ([`Atr::protocols`]; `T=15` never is one).
    /// With `PPS1`, `F` must lie from `Fd` to `Fi` and `D` from `Dd` to `Di`, the values of `TA1`
    /// or, without `TA1`, the defaults. The range is taken over the values of `F` and `D`, which is
    /// what §9.2 names, not over their codes: the codes of Tables 7 and 8 are not in the order of
    /// the values. No decodable value is below `Fd` = 372 or `Dd` = 1, so only the upper bounds are
    /// compared. Without `PPS1`, `TA1` is not read.
    ///
    /// §8.2.3 and §9.2 say what is offered and what the request proposes; that a request for
    /// another type is refused before it is sent is this crate's rule.
    ///
    /// # Errors
    ///
    /// The first that applies of [`PpsExchangeError::SpecificMode`] (`TA2` present),
    /// [`PpsExchangeError::NotOffered`], [`PpsExchangeError::Pps1`], [`PpsExchangeError::Ta1`] and
    /// [`PpsExchangeError::Pps1OutOfRange`].
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §8.2.3, §8.3, §9.2.
    pub fn for_atr(atr: &Atr<'_>, request: Pps) -> Result<Self, PpsExchangeError> {
        if atr.specific_mode().is_some() {
            return Err(PpsExchangeError::SpecificMode);
        }
        let t = request.protocol();
        if t == 15 || !atr.protocols().contains(t) {
            return Err(PpsExchangeError::NotOffered { t });
        }
        if let Some(pps1) = request.pps1() {
            let proposed = request.fi_di().map_err(PpsExchangeError::Pps1)?;
            let indicated = atr.fi_di().map_err(PpsExchangeError::Ta1)?;
            if proposed.fi.value() > indicated.fi.value()
                || proposed.di.value() > indicated.di.value()
            {
                return Err(PpsExchangeError::Pps1OutOfRange {
                    pps1,
                    indicated: indicated.to_byte(),
                });
            }
        }
        Ok(Self::new(request))
    }

    /// Advances the exchange by one event. `tx` is written by [`PpsEvent::Start`] only and needs at most
    /// [`MAX_PPS_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// A [`PpsExchangeError`] for an event out of order or a short `tx`.
    pub fn step(&mut self, event: PpsEvent, tx: &mut [u8]) -> Result<PpsStep, PpsExchangeError> {
        match (self.phase, event) {
            (Phase::Ready, PpsEvent::Start) => {
                let len = self.request.len();
                let available = tx.len();
                let out = tx.get_mut(..len).ok_or(PpsExchangeError::BufferTooSmall {
                    needed: len,
                    available,
                })?;
                out.copy_from_slice(&self.request.encode()[..len]);
                self.phase = Phase::Receiving;
                Ok(PpsStep::Send { len })
            }
            (Phase::Receiving, PpsEvent::Start) => Err(PpsExchangeError::Busy),
            (Phase::Receiving, PpsEvent::Character(c)) => Ok(self.character(c)),
            (Phase::Receiving, PpsEvent::Corrupt) => Ok(self.deactivate(PpsFailure::Corrupt)),
            (Phase::Receiving, PpsEvent::Timeout) => Ok(self.deactivate(PpsFailure::NoResponse)),
            _ => Err(PpsExchangeError::NoExchange),
        }
    }

    fn deactivate(&mut self, why: PpsFailure) -> PpsStep {
        self.phase = Phase::Done;
        PpsStep::Deactivate(why)
    }

    /// Takes one character of the response. `PPSS` and bit 8 of `PPS0` are judged as they arrive; the rest once
    /// the bytes `PPS0` announces are in (§9.2).
    fn character(&mut self, c: u8) -> PpsStep {
        self.response[self.received] = c;
        self.received += 1;
        if self.received == 1 {
            if c != PPSS {
                return self.deactivate(PpsFailure::Erroneous(PpsError::BadPpss { ppss: c }));
            }
            return PpsStep::Receive;
        }
        let pps0 = self.response[1];
        if pps0 & 0x80 != 0 {
            return self.deactivate(PpsFailure::Erroneous(PpsError::ReservedBit));
        }
        // PPSS, PPS0, the bytes bits 5 to 7 announce, and PCK.
        if self.received < 3 + (pps0 & 0x70).count_ones() as usize {
            return PpsStep::Receive;
        }
        match Pps::parse(&self.response[..self.received]) {
            Err(e) => self.deactivate(PpsFailure::Erroneous(e)),
            Ok(response) => match self.request.accepts(&response) {
                Err(e) => self.deactivate(PpsFailure::Unsuccessful(e)),
                Ok(negotiated) => {
                    self.phase = Phase::Done;
                    PpsStep::Proceed(negotiated)
                }
            },
        }
    }
}
