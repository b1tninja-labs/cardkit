//! The card's side of the PPS exchange, sans-IO: ISO/IEC 7816-3:2006 §9, the peer of [`pps`](crate::pps).
//!
//! A [`PpsCard`] is made from the card's own Answer-to-Reset after each reset and takes the characters that follow
//! it one at a time. It says whether they are a PPS request at all, and if so what to answer.
//!
//! What the standard fixes: an erroneous request is not answered (§9.1), and the card "either acknowledges" `PPS1`
//! "by echoing" it or leaves it out to continue with `Fd` and `Dd` (§9.2). What it leaves open, and this module
//! decides:
//!
//! * a first character in error is not known to be `PPSS`, so it goes to the protocol
//!   ([`PpsCardStep::NotPps`]): a T=1 card must answer an invalid first block with R(0) (§11.6.3.2 rule 7.5),
//!   and in specific mode there is no PPS. If it was a damaged `PPSS`, what the protocol answers is no PPS
//!   response and the interface device deactivates, as it would after silence;
//! * a `TA2` naming T=15, which is not a protocol, starts the first offered one;
//! * a request for a type the Answer-to-Reset did not offer (T=15 included) is not answered, since a response must
//!   repeat the type (§9.3);
//! * `PPS1` outside `Fd` to `Fi` and `Dd` to `Di`, or holding a reserved value, is left out of the response, so
//!   the exchange succeeds with `Fd` and `Dd`;
//! * `PPS2` is echoed only when it equals the card's first `TB` for T=15 and is not `00`;
//! * `PPS3`, reserved, is always left out.
//!
//! It does no I/O and keeps no clock. The caller's duties are those of [`pps`](crate::pps): the character frame,
//! the guard time, the error signal of §7.3 (mandatory for cards offering T=0), the waiting time
//! [`pps_waiting_time`](crate::pps::pps_waiting_time), and changing to the negotiated values only after the
//! response has been sent.

use core::fmt;

use apdu_core::{Atr, FiDi, MAX_PPS_LEN, Negotiated, PPSS, Pps, PpsError, ProtocolSet};

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsCardEvent {
    /// A character from the interface device.
    Character(u8),
    /// A character arrived in error and was not recovered by repetition.
    Corrupt,
    /// `WT` passed without the next character.
    Timeout,
}

/// What the card does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsCardStep {
    /// Wait for the next character.
    Receive,
    /// Send `tx[..len]`, the PPS response; then use `negotiated`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §9.3.
    Send {
        /// Bytes of the response.
        len: usize,
        /// The type and the values that hold once the response has been sent.
        negotiated: Negotiated,
    },
    /// The first character was not `PPSS`, or arrived in error: there is no PPS. The character belongs to protocol
    /// `protocol`, which the caller starts with it, as a character in error if that is what was reported (for T=1,
    /// the invalid first block that rule 7.5 answers with R(0)): the first offered one, or the one `TA2` names.
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §11.6.3.2.
    NotPps {
        /// The type `T`.
        protocol: u8,
    },
    /// Send nothing, now or later: the interface device runs out of `WT` and deactivates.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.1.
    Mute(PpsRefusal),
}

/// Why the card does not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsRefusal {
    /// A character of a request, after `PPSS`, in error.
    Corrupt,
    /// The request stopped before `PCK`.
    Timeout,
    /// Not a PPS frame.
    Malformed(PpsError),
    /// The type proposed is not one the card offers, or is 15.
    NotOffered {
        /// The type proposed.
        t: u8,
    },
}

/// An event that was refused; nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsCardError {
    /// The response was already given, or [`PpsCardStep::NotPps`] was: the characters now belong to a protocol.
    Ended,
    /// `tx` cannot hold the response.
    BufferTooSmall {
        /// Bytes of the response.
        needed: usize,
        /// Bytes of `tx`.
        available: usize,
    },
}

impl fmt::Display for PpsCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Ended => f.write_str("the PPS exchange has ended"),
            Self::BufferTooSmall { needed, available } => {
                write!(f, "PPS response of {needed} bytes does not fit {available}")
            }
        }
    }
}

impl core::error::Error for PpsCardError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Receiving,
    Muted(PpsRefusal),
    Ended,
}

/// One card's PPS exchange after one reset. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct PpsCard {
    offered: ProtocolSet,
    first_protocol: u8,
    specific: Option<u8>,
    /// `Fi` and `Di` of `TA1`; `None` when `TA1` is reserved, and then no `PPS1` is acknowledged.
    indicated: Option<FiDi>,
    /// The first `TB` for T=15.
    spu: Option<u8>,
    request: [u8; MAX_PPS_LEN],
    received: usize,
    phase: Phase,
}

impl PpsCard {
    /// The exchange for a card that answered the reset with `atr`.
    ///
    /// A card in specific mode (`TA2` present) has no PPS exchange: every first character is
    /// [`PpsCardStep::NotPps`] with the type of `TA2` (the first offered type when `TA2` names T=15).
    ///
    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §8.2.3, §8.3.
    #[must_use]
    pub fn new(atr: &Atr<'_>) -> Self {
        Self {
            offered: atr.protocols(),
            first_protocol: atr.first_protocol(),
            specific: atr.specific_mode().map(|m| {
                if m.protocol == 15 {
                    atr.first_protocol()
                } else {
                    m.protocol
                }
            }),
            indicated: atr.fi_di().ok(),
            spu: atr.type_15_bytes().and_then(|g| g.tb),
            request: [0; MAX_PPS_LEN],
            received: 0,
            phase: Phase::Receiving,
        }
    }

    /// Advances the exchange by one event. `tx` is written only with [`PpsCardStep::Send`] and needs at most
    /// [`MAX_PPS_LEN`] bytes. After [`PpsCardStep::Mute`] every event says the same again.
    ///
    /// # Errors
    ///
    /// A [`PpsCardError`], leaving the state as it was.
    pub fn step(
        &mut self,
        event: PpsCardEvent,
        tx: &mut [u8],
    ) -> Result<PpsCardStep, PpsCardError> {
        match self.phase {
            Phase::Ended => Err(PpsCardError::Ended),
            Phase::Muted(why) => Ok(PpsCardStep::Mute(why)),
            Phase::Receiving => match event {
                PpsCardEvent::Character(c) => self.character(c, tx),
                PpsCardEvent::Corrupt if self.received == 0 => Ok(self.not_pps()),
                PpsCardEvent::Corrupt => Ok(self.mute(PpsRefusal::Corrupt)),
                // Before the first character there is no request whose `WT` could run out.
                PpsCardEvent::Timeout if self.received == 0 => Ok(PpsCardStep::Receive),
                PpsCardEvent::Timeout => Ok(self.mute(PpsRefusal::Timeout)),
            },
        }
    }

    fn mute(&mut self, why: PpsRefusal) -> PpsCardStep {
        self.phase = Phase::Muted(why);
        PpsCardStep::Mute(why)
    }

    fn not_pps(&mut self) -> PpsCardStep {
        self.phase = Phase::Ended;
        PpsCardStep::NotPps {
            protocol: self.specific.unwrap_or(self.first_protocol),
        }
    }

    fn character(&mut self, c: u8, tx: &mut [u8]) -> Result<PpsCardStep, PpsCardError> {
        if self.received == 0 && (c != PPSS || self.specific.is_some()) {
            return Ok(self.not_pps());
        }
        // The count is kept only once the step succeeds, so a short `tx` can be retried.
        self.request[self.received] = c;
        let received = self.received + 1;
        if received >= 2 {
            let pps0 = self.request[1];
            if pps0 & 0x80 != 0 {
                return Ok(self.mute(PpsRefusal::Malformed(PpsError::ReservedBit)));
            }
            // PPSS, PPS0, the bytes bits 5 to 7 announce, and PCK.
            if received == 3 + (pps0 & 0x70).count_ones() as usize {
                return self.answer(received, tx);
            }
        }
        self.received = received;
        Ok(PpsCardStep::Receive)
    }

    /// Judges the complete request in `request[..len]`.
    fn answer(&mut self, len: usize, tx: &mut [u8]) -> Result<PpsCardStep, PpsCardError> {
        let request = match Pps::parse(&self.request[..len]) {
            Ok(request) => request,
            Err(e) => return Ok(self.mute(PpsRefusal::Malformed(e))),
        };
        let t = request.protocol();
        if t == 15 || !self.offered.contains(t) {
            return Ok(self.mute(PpsRefusal::NotOffered { t }));
        }
        // §9.2: "from Fd to Fi and from Dd to Di", values of F and D. No value is below Fd or Dd.
        let pps1 = request.pps1().filter(|_| {
            matches!(
                (request.fi_di(), self.indicated),
                (Ok(p), Some(i)) if p.fi.value() <= i.fi.value() && p.di.value() <= i.di.value()
            )
        });
        let pps2 = request.pps2().filter(|&b| b != 0 && self.spu == Some(b));
        // `t` is four bits of PPS0 and the response only leaves bytes out, so neither step below fails.
        let Ok(response) = Pps::new(t, pps1, pps2, None) else {
            return Ok(self.mute(PpsRefusal::NotOffered { t }));
        };
        let Ok(negotiated) = request.accepts(&response) else {
            return Ok(self.mute(PpsRefusal::NotOffered { t }));
        };
        let needed = response.len();
        let available = tx.len();
        tx.get_mut(..needed)
            .ok_or(PpsCardError::BufferTooSmall { needed, available })?
            .copy_from_slice(&response.encode()[..needed]);
        self.phase = Phase::Ended;
        Ok(PpsCardStep::Send {
            len: needed,
            negotiated,
        })
    }
}
