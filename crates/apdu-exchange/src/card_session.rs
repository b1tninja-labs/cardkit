//! The card's whole side of one activation, sans-IO: reset, Answer-to-Reset, PPS or the first protocol character,
//! then T=0 or T=1.
//!
//! A [`CardSession`] ties [`PpsCard`], [`T0Card`] and
//! [`T1Card`] together. The caller reports each reset with the Answer-to-Reset to give,
//! then every character, and is told what to send, what command to run and when to change speed. It does no I/O,
//! keeps no clock and allocates nothing.
//!
//! # Speed
//!
//! After every reset the values are `Fd` and `Dd` (§8.1): the caller puts them in force when it reports
//! [`CardSessionEvent::Reset`], before it sends the Answer-to-Reset. They change in two places only, each told by the
//! `then` field of [`CardSessionStep::Send`], to be applied once the last character of those bytes has been sent:
//!
//! * after the Answer-to-Reset of a card in specific mode (`TA2` present, §6.3.1): the values of `TA1`, or the
//!   card's own implicit ones when bit 5 of `TA2` is 1 (§8.3);
//! * after a PPS response that acknowledges `PPS1` (§9.2, §9.3).
//!
//! # The caller's duties
//!
//! * The application is reset with the card: after a reset event, forget whatever a previous session left in it
//!   (selected application, security status, bytes counted as delivered).
//! * The character frame and convention, guard times, and in the Answer-to-Reset, PPS and T=0 the error signal and
//!   repetition of §7.3. [`CardSessionEvent::Corrupt`] is a character that repetition did not recover.
//! * [`CardSessionEvent::Timeout`] when the waiting time of a PPS request (§9.1) or the larger of `CWT` and `BGT`
//!   within a T=1 block passes ([`T1Timing::loss_of_sync_silence`](crate::timing::T1Timing::loss_of_sync_silence),
//!   §11.6.3.2 rule 6.1). Under T=1 it is what ends a block whose length cannot be trusted.
//! * The card's own waiting time: [`CardSessionEvent::Null`] (T=0) or [`CardSessionEvent::RequestWtx`] (T=1)
//!   before it runs out; [`CardSession::t0_waiting_time`] and [`CardSession::t1_timing`] give the figures.
//!
//! # What this module decides where the standard is silent
//!
//! * Only T=0 and T=1 are run. An Answer-to-Reset offering or naming another protocol is refused, so that no PPS
//!   can agree on one.
//! * A reset whose Answer-to-Reset is refused leaves the session inactive: the old state does not survive a reset.
//! * A warm reset needs an earlier cold reset.
//! * Under T=0 an unrecovered character makes the card mute until the next reset: the header or data could no
//!   longer be told apart.
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §6, §7, §8, §9, §11.
//!
//! ```
//! use apdu_exchange::card_session::{
//!     CardSession, CardSessionEvent, CardSessionStep, ResetKind, TX_LEN,
//! };
//!
//! let mut card = CardSession::new();
//! let (mut tx, mut command) = ([0; TX_LEN], [0; 261]);
//! // `3B 00`: T=0, negotiable mode. Constructed.
//! let reset = CardSessionEvent::Reset { kind: ResetKind::Cold, atr: &[0x3B, 0x00] };
//! let step = card.step(reset, &[], &mut tx, &mut command).unwrap();
//! assert_eq!(step, CardSessionStep::Send { len: 2, then: None, drops_command: false });
//! // The first character is not `FF`, so there is no PPS: it is the class byte of a T=0 header.
//! let step = card.step(CardSessionEvent::Character(0x00), &[], &mut tx, &mut command).unwrap();
//! assert_eq!(step, CardSessionStep::Receive);
//! assert_eq!(card.protocol(), Some(0));
//! ```

use core::fmt;

use apdu_core::t1::{MAX_INF_LEN, Params, ParamsError};
use apdu_core::{Atr, AtrError, ClockCycles, FiDi, FiDiError, Negotiated, StatusWord};

use crate::pps_card::{PpsCard, PpsCardError, PpsCardEvent, PpsCardStep, PpsRefusal};
use crate::t0::HEADER_LEN;
use crate::t0_card::{self, CardError, CardEvent as T0Event, CardStep as T0Step, T0Card, Transfer};
use crate::t1::T1Error;
use crate::t1_card::{CardEvent as T1Event, CardStep as T1Step, T1Card};
use crate::timing::T1Timing;

/// What `tx` must hold at every step: the longest T=0 answer or T=1 block; the Answer-to-Reset is shorter.
///
/// Source: ISO/IEC 7816-3:2006 §10.3, §11.3.1.
pub const TX_LEN: usize = t0_card::TX_LEN;

/// NAD, PCB and LEN, at most 255 bytes of information (`FF` is reserved and judged once it is in) and a CRC.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.1, §11.3.2.3, §11.3.4.
const BLOCK_LEN: usize = 3 + MAX_INF_LEN + 1 + 2;

/// Which reset the interface device made.
///
/// Source: ISO/IEC 7816-3:2006 §6.2.2, §6.2.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetKind {
    /// The reset that ends an activation.
    Cold,
    /// A reset with `VCC` powered and `CLK` running. Its Answer-to-Reset may differ from the previous one.
    Warm,
}

/// The transmission parameters `F` and `D` in force.
///
/// Source: ISO/IEC 7816-3:2006 §7.1, §8.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Speed {
    /// These values.
    Values(FiDi),
    /// The card's implicit values, which the interface bytes do not define (bit 5 of `TA2`).
    Implicit,
}

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSessionEvent<'a> {
    /// The interface device reset the card, at any point; `atr` is the Answer-to-Reset to give, `TS` to the last
    /// byte, as [`AtrSpec`](apdu_core::AtrSpec) writes it. Source: §6.2.
    Reset {
        /// Cold or warm.
        kind: ResetKind,
        /// The Answer-to-Reset.
        atr: &'a [u8],
    },
    /// One character arrived.
    Character(u8),
    /// A character arrived in error and was not recovered.
    Corrupt,
    /// A waiting time between characters of the interface device passed. See the [module documentation](self).
    Timeout,
    /// T=0: the answer to [`CardSessionStep::Header`], as [`t0_card::CardEvent::Transfer`].
    Transfer(Transfer),
    /// T=0: end the command of [`CardSessionStep::Header`] with this status, as [`t0_card::CardEvent::Refuse`].
    Refuse(StatusWord),
    /// The response APDU to [`CardSessionStep::Command`] is in `response`.
    Respond,
    /// T=0: send the NULL byte `60`. Source: §10.3.3.
    Null,
    /// T=1: ask for this many times `BWT`. Source: §11.6.2.3 rule 3.
    RequestWtx(u8),
    /// T=1: offer a new IFSC. Source: §11.6.2.3 rule 4.
    RequestIfs(u8),
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSessionStep {
    /// Nothing to send: wait for a character or, when a command is being processed, carry on with it. Under T=1
    /// with chain turns on, also the caller's turn ([`T1Card::chain_turn`]).
    Receive,
    /// Send `tx[..len]`, then, if `then` is given, change to that speed, and wait.
    Send {
        /// Bytes in the `tx` buffer.
        len: usize,
        /// The speed that holds once the last character has been sent, when it changes. Source: §6.3.1, §9.3.
        then: Option<Speed>,
        /// T=1: the block answers S(RESYNCH request) or S(ABORT request), so the command or response in
        /// progress is abandoned (§11.6.3.2).
        drops_command: bool,
    },
    /// T=0: say which way the data of the command with this header moves ([`t0_card::CardStep::Header`]).
    Header([u8; HEADER_LEN]),
    /// A command APDU is in `command[..len]`. Process it and report [`CardSessionEvent::Respond`].
    Command {
        /// Bytes of the command APDU.
        len: usize,
    },
    /// Send nothing until the next reset. Every event but a reset gets this again.
    Mute(CardMute),
    /// T=1: the card's S(ABORT request) was answered ([`t1_card::CardStep::Aborted`](crate::t1_card::CardStep)).
    Aborted,
}

/// Why the card is silent until the next reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardMute {
    /// The PPS request gets no response (§9.1).
    Pps(PpsRefusal),
    /// Under T=0 a character was not recovered.
    Character,
}

/// Why an event was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSessionError {
    /// No reset has been taken yet, or a warm reset came before any cold one.
    Inactive,
    /// The event belongs to the other protocol, or no protocol has been selected.
    WrongProtocol,
    /// `tx` holds less than [`TX_LEN`].
    TxBufferTooSmall {
        /// Bytes `tx` has.
        available: usize,
    },
    /// The Answer-to-Reset given does not parse.
    Atr(AtrError),
    /// The Answer-to-Reset offers or names a protocol this session does not run.
    UnsupportedProtocol {
        /// The type `T`.
        t: u8,
    },
    /// A reserved value in the T=1 bytes of the Answer-to-Reset.
    T1Params(ParamsError),
    /// The card is in specific mode with `TA1` in force, and `TA1` is reserved.
    Ta1(FiDiError),
    /// The PPS exchange refused the event.
    Pps(PpsCardError),
    /// The T=0 card refused the event.
    T0(CardError),
    /// The T=1 card refused the event.
    T1(T1Error),
}

impl fmt::Display for CardSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Inactive => f.write_str("the card has not been reset"),
            Self::WrongProtocol => f.write_str("the event does not belong to the protocol in use"),
            Self::TxBufferTooSmall { available } => {
                write!(
                    f,
                    "a transmit buffer of {available} bytes is below {TX_LEN}"
                )
            }
            Self::Atr(e) => write!(f, "Answer-to-Reset: {e}"),
            Self::UnsupportedProtocol { t } => write!(f, "protocol T={t} is not run"),
            Self::T1Params(e) => write!(f, "T=1 parameters: {e}"),
            Self::Ta1(e) => write!(f, "TA1: {e}"),
            Self::Pps(e) => e.fmt(f),
            Self::T0(e) => e.fmt(f),
            Self::T1(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for CardSessionError {}

/// What the Answer-to-Reset leaves for after the protocol is selected.
#[derive(Clone, Copy, Debug)]
struct Card {
    t1: Params,
    /// `WI`.
    wi: u8,
    /// `N` of `TC1`.
    n: u8,
    /// `Fi` and `Di` of `TA1`; `None` when reserved.
    indicated: Option<FiDi>,
    /// T=15 is present, so `R` of the guard time is `TA1`'s pair.
    t15: bool,
}

#[derive(Clone, Debug)]
enum Phase {
    Inactive,
    /// The Answer-to-Reset is out; the next characters may be a PPS request.
    Selecting(PpsCard),
    T0(T0Card),
    T1(T1Card),
    Mute(CardMute),
}

/// The T=1 block being received.
#[derive(Clone, Debug)]
struct Partial {
    bytes: [u8; BLOCK_LEN],
    received: usize,
    /// A character of it was in error.
    broken: bool,
    /// `LEN` itself was, so only a time-out ends the block.
    unbounded: bool,
}

impl Partial {
    const EMPTY: Self = Self {
        bytes: [0; BLOCK_LEN],
        received: 0,
        broken: false,
        unbounded: false,
    };

    fn clear(&mut self) {
        self.received = 0;
        self.broken = false;
        self.unbounded = false;
    }
}

/// The card side of one activation after another. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct CardSession {
    phase: Phase,
    card: Card,
    speed: Speed,
    negotiated: Option<Negotiated>,
    block: Partial,
    chain_turns: bool,
}

impl Default for CardSession {
    fn default() -> Self {
        Self::new()
    }
}

impl CardSession {
    /// A card that is not activated.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Inactive,
            card: Card {
                t1: Params::DEFAULT,
                wi: 10,
                n: 0,
                indicated: Some(FiDi::DEFAULT),
                t15: false,
            },
            speed: Speed::Values(FiDi::DEFAULT),
            negotiated: None,
            block: Partial::EMPTY,
            chain_turns: false,
        }
    }

    /// The interface device deactivated the card: only a cold reset follows. Source: §6.4.
    pub fn deactivate(&mut self) {
        self.phase = Phase::Inactive;
        self.speed = Speed::Values(FiDi::DEFAULT);
        self.negotiated = None;
        self.block.clear();
    }

    /// The protocol in use, 0 or 1; `None` before it is selected, when mute and when inactive.
    #[must_use]
    pub const fn protocol(&self) -> Option<u8> {
        match self.phase {
            Phase::T0(_) => Some(0),
            Phase::T1(_) => Some(1),
            _ => None,
        }
    }

    /// The speed that holds once every `then` given so far has been applied.
    #[must_use]
    pub const fn speed(&self) -> Speed {
        self.speed
    }

    /// What the PPS exchange of this reset agreed, if there was one. `pps2` says whether SPU is used.
    #[must_use]
    pub const fn negotiated(&self) -> Option<Negotiated> {
        self.negotiated
    }

    /// The T=0 card, when T=0 is in use.
    #[must_use]
    pub const fn t0(&self) -> Option<&T0Card> {
        match &self.phase {
            Phase::T0(card) => Some(card),
            _ => None,
        }
    }

    /// The T=1 card, when T=1 is in use.
    #[must_use]
    pub const fn t1(&self) -> Option<&T1Card> {
        match &self.phase {
            Phase::T1(card) => Some(card),
            _ => None,
        }
    }

    /// The T=1 card, for [`T1Card::request_abort`].
    pub const fn t1_mut(&mut self) -> Option<&mut T1Card> {
        match &mut self.phase {
            Phase::T1(card) => Some(card),
            _ => None,
        }
    }

    /// [`T1Card::set_chain_turns`], kept over resets, so that it holds from the first block of a session.
    pub fn set_chain_turns(&mut self, on: bool) {
        self.chain_turns = on;
        if let Phase::T1(card) = &mut self.phase {
            card.set_chain_turns(on);
        }
    }

    /// The T=0 waiting time, `WI x 960 x Fi / f`, with `Fi` of `TA1`; `None` unless T=0 is in use and both
    /// values are defined.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.2, §8.3.
    #[must_use]
    pub fn t0_waiting_time(&self) -> Option<ClockCycles> {
        self.t0()?;
        self.card.indicated?.t0_waiting_time(self.card.wi).ok()
    }

    /// The T=1 waits and guard times at the speed in force; `None` unless T=1 is in use and the values are
    /// defined.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.2, §11.4.3, §8.3.
    #[must_use]
    pub fn t1_timing(&self) -> Option<T1Timing> {
        self.t1()?;
        let Speed::Values(etu) = self.speed else {
            return None;
        };
        Some(T1Timing {
            etu,
            ratio: if self.card.t15 {
                self.card.indicated?
            } else {
                etu
            },
            params: self.card.t1,
            extra_guard_time: self.card.n,
        })
    }

    /// Advances the session by one event.
    ///
    /// `response` is the response APDU, read as [`T0Card::step`] and [`T1Card::step`] read it: it must stay the
    /// same until the next command. `tx` receives the bytes to send and must hold [`TX_LEN`]. `command` receives
    /// the command APDU and must be the same buffer for the whole of a command; its size is what
    /// [`T0Card::step`] and [`T1Card::step`] need.
    ///
    /// # Errors
    ///
    /// A [`CardSessionError`]. The state does not change, except that a reset whose Answer-to-Reset is
    /// refused leaves the session inactive. After [`T1Error::CommandBufferTooSmall`] the last character can be given again.
    pub fn step(
        &mut self,
        event: CardSessionEvent<'_>,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardSessionStep, CardSessionError> {
        if tx.len() < TX_LEN {
            return Err(CardSessionError::TxBufferTooSmall {
                available: tx.len(),
            });
        }
        if let CardSessionEvent::Reset { kind, atr } = event {
            return self.reset(kind, atr, tx);
        }
        match &mut self.phase {
            Phase::Inactive => Err(CardSessionError::Inactive),
            Phase::Mute(why) => Ok(CardSessionStep::Mute(*why)),
            Phase::Selecting(_) => self.select(event, response, tx, command),
            Phase::T0(_) => self.t0_step(event, response, tx, command),
            Phase::T1(_) => self.t1_step(event, response, tx, command),
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §6.2, §6.3.1, §8.
    fn reset(
        &mut self,
        kind: ResetKind,
        bytes: &[u8],
        tx: &mut [u8],
    ) -> Result<CardSessionStep, CardSessionError> {
        if kind == ResetKind::Warm && matches!(self.phase, Phase::Inactive) {
            return Err(CardSessionError::Inactive);
        }
        self.deactivate();
        let atr = Atr::parse(bytes).map_err(CardSessionError::Atr)?;
        let named = atr.specific_mode().map(|m| m.protocol);
        // T=15 is not a protocol (§8.2.3).
        if let Some(t) =
            (2..15).find(|&t| atr.protocols().contains(t) || named.is_some_and(|n| n == t))
        {
            return Err(CardSessionError::UnsupportedProtocol { t });
        }
        let t1 = Params::from_atr(&atr)
            .map_err(CardSessionError::T1Params)?
            .unwrap_or(Params::DEFAULT);
        let then = match atr.specific_mode() {
            None => None,
            Some(m) if m.implicit_parameters => Some(Speed::Implicit),
            Some(_) => {
                let values = atr.fi_di().map_err(CardSessionError::Ta1)?;
                (values != FiDi::DEFAULT).then_some(Speed::Values(values))
            }
        };
        self.card = Card {
            t1,
            wi: atr.waiting_integer(),
            n: atr.extra_guard_time(),
            indicated: atr.fi_di().ok(),
            t15: atr.protocols().contains(15),
        };
        if let Some(speed) = then {
            self.speed = speed;
        }
        self.phase = Phase::Selecting(PpsCard::new(&atr));
        // `Atr::parse` takes at most `MAX_ATR_LEN` (33) bytes, and `tx` holds more.
        tx[..bytes.len()].copy_from_slice(bytes);
        Ok(CardSessionStep::Send {
            len: bytes.len(),
            then,
            drops_command: false,
        })
    }

    /// The protocol `t` begins. Only 0 and 1 get past [`reset`](Self::reset).
    fn begin(&mut self, t: u8) -> Result<(), CardSessionError> {
        self.phase = if t == 0 {
            Phase::T0(T0Card::new())
        } else {
            let mut card = T1Card::new(self.card.t1).map_err(CardSessionError::T1)?;
            card.set_chain_turns(self.chain_turns);
            Phase::T1(card)
        };
        Ok(())
    }

    /// Source: ISO/IEC 7816-3:2006 §6.3.1, §9.
    fn select(
        &mut self,
        event: CardSessionEvent<'_>,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardSessionStep, CardSessionError> {
        let Phase::Selecting(pps) = &mut self.phase else {
            return Err(CardSessionError::WrongProtocol);
        };
        let given = match event {
            CardSessionEvent::Character(c) => PpsCardEvent::Character(c),
            CardSessionEvent::Corrupt => PpsCardEvent::Corrupt,
            CardSessionEvent::Timeout => PpsCardEvent::Timeout,
            _ => return Err(CardSessionError::WrongProtocol),
        };
        match pps.step(given, tx).map_err(CardSessionError::Pps)? {
            PpsCardStep::Receive => Ok(CardSessionStep::Receive),
            PpsCardStep::Send { len, negotiated } => {
                self.begin(negotiated.protocol)?;
                self.negotiated = Some(negotiated);
                let speed = Speed::Values(negotiated.fi_di);
                let then = (speed != self.speed).then_some(speed);
                self.speed = speed;
                Ok(CardSessionStep::Send {
                    len,
                    then,
                    drops_command: false,
                })
            }
            // The character is the protocol's.
            PpsCardStep::NotPps { protocol } => {
                self.begin(protocol)?;
                if protocol == 0 {
                    self.t0_step(event, response, tx, command)
                } else {
                    self.t1_step(event, response, tx, command)
                }
            }
            PpsCardStep::Mute(why) => Ok(self.mute(CardMute::Pps(why))),
        }
    }

    fn mute(&mut self, why: CardMute) -> CardSessionStep {
        self.phase = Phase::Mute(why);
        CardSessionStep::Mute(why)
    }

    /// Source: ISO/IEC 7816-3:2006 §10.
    fn t0_step(
        &mut self,
        event: CardSessionEvent<'_>,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardSessionStep, CardSessionError> {
        let Phase::T0(card) = &mut self.phase else {
            return Err(CardSessionError::WrongProtocol);
        };
        let given = match event {
            CardSessionEvent::Character(c) => T0Event::Character(c),
            CardSessionEvent::Transfer(t) => T0Event::Transfer(t),
            CardSessionEvent::Refuse(sw) => T0Event::Refuse(sw),
            CardSessionEvent::Respond => T0Event::Respond,
            CardSessionEvent::Null => T0Event::Null,
            CardSessionEvent::Corrupt => return Ok(self.mute(CardMute::Character)),
            // The card times nothing the interface device sends under T=0 (§10.2 gives WT for it to wait).
            CardSessionEvent::Timeout => return Ok(CardSessionStep::Receive),
            _ => return Err(CardSessionError::WrongProtocol),
        };
        let step = card
            .step(given, response, tx, command)
            .map_err(CardSessionError::T0)?;
        Ok(match step {
            T0Step::Receive => CardSessionStep::Receive,
            T0Step::Header(header) => CardSessionStep::Header(header),
            T0Step::Command { len } => CardSessionStep::Command { len },
            T0Step::Send { len } => CardSessionStep::Send {
                len,
                then: None,
                drops_command: false,
            },
        })
    }

    /// Collects the characters of a block and gives whole blocks to the T=1 card.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.3.1 (NAD, PCB, LEN, INF, EDC), §11.4.3 (CWT ends a block whose length is in
    /// doubt), §11.6.3.2.
    fn t1_step(
        &mut self,
        event: CardSessionEvent<'_>,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardSessionStep, CardSessionError> {
        let Phase::T1(card) = &mut self.phase else {
            return Err(CardSessionError::WrongProtocol);
        };
        let block = &mut self.block;
        let given = match event {
            CardSessionEvent::Character(_) | CardSessionEvent::Corrupt => {
                let at = block.received;
                let c = if let CardSessionEvent::Character(c) = event {
                    c
                } else {
                    block.broken = true;
                    block.unbounded |= at == 2;
                    0
                };
                // Past the longest block only the fact that more arrived is kept.
                let Some(slot) = block.bytes.get_mut(at) else {
                    block.broken = true;
                    return Ok(CardSessionStep::Receive);
                };
                *slot = c;
                let received = at + 1;
                let whole = received >= 3
                    && !block.unbounded
                    && received == 3 + usize::from(block.bytes[2]) + self.card.t1.edc.len();
                if !whole {
                    block.received = received;
                    return Ok(CardSessionStep::Receive);
                }
                if block.broken {
                    T1Event::Corrupt
                } else {
                    T1Event::Received(&block.bytes[..received])
                }
            }
            CardSessionEvent::Timeout if block.received == 0 => {
                return Ok(CardSessionStep::Receive);
            }
            CardSessionEvent::Timeout => T1Event::Corrupt,
            CardSessionEvent::Respond => T1Event::Respond,
            CardSessionEvent::RequestWtx(mult) => T1Event::RequestWtx(mult),
            CardSessionEvent::RequestIfs(ifs) => T1Event::RequestIfs(ifs),
            _ => return Err(CardSessionError::WrongProtocol),
        };
        let ends_block = matches!(given, T1Event::Received(_) | T1Event::Corrupt);
        let step = card
            .step(given, response, tx, command)
            .map_err(CardSessionError::T1)?;
        if ends_block {
            block.clear();
        }
        Ok(match step {
            T1Step::Wait => CardSessionStep::Receive,
            T1Step::Command { len } => CardSessionStep::Command { len },
            T1Step::Aborted => CardSessionStep::Aborted,
            T1Step::Send { len, drops_command } => CardSessionStep::Send {
                len,
                then: None,
                drops_command,
            },
        })
    }
}
