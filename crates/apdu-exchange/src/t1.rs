//! The interface-device side of T=1: a sans-IO state machine for chaining, IFSC and IFSD, waiting time
//! extension and error recovery.
//!
//! It turns one command APDU into blocks and the card's blocks back into one response APDU
//! (ISO/IEC 7816-3:2006 §12.3: the APDU is the information field, or the concatenation of chained
//! information fields, unchanged). It does no I/O and keeps no clock: the caller sends the bytes it is
//! handed, waits for a block, and reports what happened as an [`Event`].
//!
//! This is the transport layer *below* [`Transmit`](crate::Transmit): a transport that talks T=1 to a card
//! (a TPDU-level reader, a serial reader) can implement `Transmit` with it. It is not T=1 command chaining of
//! the class byte, which is `apdu_core::Fragmenter`.
//!
//! # Not built
//!
//! * The card side: see [`t1_card`](crate::t1_card). This engine implements only the interface device's rules.
//! * Timing. The caller measures BWT, CWT and BGT and reports a time-out; [`Step::Send`] carries the BWT
//!   multiplier of a waiting time extension, and [`timing::T1Timing`](crate::timing::T1Timing) computes the waits.
//! * Handing the caller what the card sends after it aborted its own chain: Annex A scenario 26 shows an I-block,
//!   and the text does not say what it carries, so it is acknowledged in the sequence numbers and discarded (see
//!   [`Event::Received`]).
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §11.6 (rule numbers below are those of §11.6.2.3 and §11.6.3.2).

use core::fmt;

use apdu_core::t1::{
    Block, BlockError, DEFAULT_IFS, Edc, MAX_INF_LEN, NAD_INVALID, Params, Pcb, RCode, SKind, dad,
    sad,
};

/// Consecutive failures to receive an error-free block after which the interface device stops
/// retransmitting: the first failure plus two further attempts.
///
/// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 7.4.2 ("a maximum of two further attempts in succession before
/// transmitting S(RESYNCH request)") and rule 7.4.1 (the same count at the start, before a warm reset).
pub const MAX_CONSECUTIVE_FAILURES: u8 = 3;

/// Transmissions of S(RESYNCH request) that may fail in succession before a warm reset.
///
/// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 6.4 ("failed a maximum of three times in succession").
pub const MAX_RESYNCH_ATTEMPTS: u8 = 3;

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Begin a command: the APDU is the `command` argument of [`T1Engine::step`].
    Start,
    /// Begin an S(IFS request) offering this IFSD (1 to 254).
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 4 ("The interface device transmits S(IFS request) to indicate a
    /// new IFSD it can support").
    StartIfsRequest(u8),
    /// Begin an S(RESYNCH request), the second level of recovery. Allowed when idle or after a failure.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 6.
    StartResynch,
    /// A block arrived: every byte from NAD to the epilogue, as received.
    ///
    /// After the engine has answered an S(ABORT request) the transaction stays open until the card has finished
    /// (rule 9, Annex A scenarios 26 and 27). When the card aborted the chain it was receiving, it gives back the
    /// right to transmit with R(N(R)), N(R) the N(S) of the engine's next I-block. When it aborted its own chain,
    /// it sends its next I-block (or a chain of them, which is acknowledged and discarded); an R-block with that
    /// N(R) is taken too, since rule 9 allows one. An R-block that reports an error is not taken. Either ends the transaction with [`T1Error::Aborted`], with no
    /// resynchronisation. A repeated S(ABORT request) is answered again, and an invalid block or a time-out is
    /// answered with an R-block (rule 7.3), under the usual limit of failures.
    Received(&'a [u8]),
    /// Characters arrived but cannot form a block: a character parity error, or a framing failure the caller
    /// could not turn into a byte string. Answered with an R-block carrying the error code `0001`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.3.2.2 (`0-N(R)-0001` redundancy code error or character parity error),
    /// §11.6.3.1.
    Corrupt,
    /// The wait for a block ran out (BWT, or the silence of rule 6.1 after a loss of synchronisation).
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.1 ("BWT time-out"), §11.6.3.2 rule 7.1 to 7.3, 7.6.
    Timeout,
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send `tx[..len]`, then wait for a block. Wait `bwt_multiplier` times BWT: 1 normally, the card's value
    /// after an S(WTX response).
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 3 ("S(WTX request) where INF conveys one byte encoding an
    /// integer multiplier of the BWT value ... The time allocated starts at the leading edge of the last
    /// character of S(WTX response)").
    Send {
        /// Bytes of the block in the `tx` buffer.
        len: usize,
        /// Multiplier of BWT for the wait that follows this transmission.
        bwt_multiplier: u8,
    },
    /// The transaction is complete. For a command it is the response APDU, `out[..len]`; for an IFS request
    /// `len` is 0.
    Done {
        /// Bytes of the response APDU in the `out` buffer.
        len: usize,
    },
    /// The recovery levels that belong to the engine are exhausted: perform a warm reset or deactivate, and
    /// build a new engine from the new Answer-to-Reset. The engine refuses every further event.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.1 (levels of resynchronisation), rules 6.4, 7.4.1.
    WarmReset,
}

/// Why a transaction failed without a protocol recovery, or an event was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T1Error {
    /// NAD `FF` is invalid.
    InvalidNad,
    /// A command APDU of no bytes.
    EmptyCommand,
    /// An IFS outside 1 to 254 (`00` and `FF` are reserved).
    InvalidIfs(u8),
    /// A start event while a transaction is running.
    Busy,
    /// A block or a timeout with no transaction running.
    NoTransaction,
    /// The last transaction failed in a way that leaves the sequence numbers unknown; send
    /// [`Event::StartResynch`] first.
    NeedsResync,
    /// The engine returned [`Step::WarmReset`] and must be replaced.
    NeedsWarmReset,
    /// The `command` argument is shorter than what was already sent: it is not the APDU that was started.
    CommandChanged,
    /// A block could not be built, normally because `tx` is too small (259 bytes always suffice, 258 with an LRC).
    Block(BlockError),
    /// The command APDU the card is receiving does not fit its buffer (card side, [`T1Card`](crate::t1_card::T1Card)).
    CommandBufferTooSmall {
        /// Bytes the command needs so far.
        needed: usize,
        /// Bytes the buffer has.
        available: usize,
    },
    /// The response APDU does not fit `out`. The card still holds the rest of the chain: resynchronise.
    ResponseBufferTooSmall {
        /// Bytes the response needs so far.
        needed: usize,
        /// Bytes `out` has.
        available: usize,
    },
    /// An S(RESYNCH response) arrived: the protocol is back at its initial state (N(S) 0 both ways, IFSC and
    /// IFSD at their initial values) and the command in progress is lost. Send it again.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 6, rule 6.3, rule 6.5 (the previously transmitted block is
    /// assumed not to have been received).
    Resynchronised,
    /// The chain was aborted, by the card or by [`T1Engine::request_abort`], and the S(ABORT) exchange is over:
    /// the command has failed, the sequence numbers are in step and the engine takes the next command.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 9, Annex A scenarios 25 to 28.
    Aborted,
}

impl fmt::Display for T1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidNad => f.write_str("NAD FF is invalid"),
            Self::EmptyCommand => f.write_str("empty command APDU"),
            Self::InvalidIfs(v) => write!(f, "IFS {v:02X} is outside 01..=FE"),
            Self::Busy => f.write_str("a transaction is already running"),
            Self::NoTransaction => f.write_str("no transaction is running"),
            Self::NeedsResync => f.write_str("the protocol needs a resynchronisation"),
            Self::NeedsWarmReset => f.write_str("the protocol needs a warm reset"),
            Self::CommandChanged => f.write_str("the command is not the one that was started"),
            Self::Block(e) => write!(f, "block: {e}"),
            Self::ResponseBufferTooSmall { needed, available } => {
                write!(f, "response of {needed} bytes does not fit {available}")
            }
            Self::CommandBufferTooSmall { needed, available } => {
                write!(f, "command of {needed} bytes does not fit {available}")
            }
            Self::Resynchronised => f.write_str("resynchronised; send the command again"),
            Self::Aborted => f.write_str("the card aborted the chain"),
        }
    }
}

impl core::error::Error for T1Error {}

impl From<BlockError> for T1Error {
    fn from(e: BlockError) -> Self {
        Self::Block(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// A command is going out; the block in flight is `Last::I`.
    Sending,
    /// The card's I-blocks are coming in.
    Receiving,
    /// S(IFS request) outstanding.
    Ifs,
    /// S(RESYNCH request) outstanding.
    Resync,
    /// S(ABORT response) was sent for a chain of ours the card was receiving: its R-block is due.
    AbortedSend,
    /// S(ABORT response) was sent for a chain of the card's: its next I-block (or an R-block) is due.
    AbortedReceive,
    /// Our own S(ABORT request) is outstanding.
    AbortReq,
    /// A transaction ended in a way that needs a resynchronisation.
    Failed,
    /// Warm reset needed.
    Dead,
}

/// The last block this side transmitted, enough to repeat it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    I,
    R { code: RCode },
    SRequest { kind: SKind, inf: u8 },
    SResponse,
}

/// Whether [`T1Engine::request_abort`] was called for the command in progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AbortAsk {
    No,
    Yes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Edc,
    Other,
}

/// The interface-device side of T=1. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct T1Engine {
    nad: u8,
    edc: Edc,
    initial_ifsc: u8,
    ifsc: u8,
    ifsd: u8,
    /// N(S) of the next (or the in-flight) I-block of ours.
    ns: bool,
    /// N(S) the card's next I-block must carry; also the N(R) of every R-block we send.
    card_ns: bool,
    /// A valid block has been received since the protocol started.
    started: bool,
    phase: Phase,
    last: Last,
    /// Command bytes acknowledged so far.
    sent: usize,
    /// Length of the information field of the I-block in flight, and whether it is chained.
    in_flight: (usize, bool),
    received: usize,
    failures: u8,
    resync_tries: u8,
    /// [`T1Engine::request_abort`] was called: the next transmission inside a chain is S(ABORT request).
    abort_pending: AbortAsk,
}

impl T1Engine {
    /// A new engine for the parameters read from the Answer-to-Reset ([`Params::from_atr`]) and the node
    /// address of the interface device's side (`apdu_core::t1::nad`; `0` when addressing is not used).
    ///
    /// IFSC starts at `params.ifsc` and IFSD at 32; N(S) of both sides starts at 0.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.2 (initial IFSC from the first `TA` for T=1, IFSD 32), §11.6.2.1 ("At the
    /// start of the transmission protocol ... the initial value is N(S) = 0").
    ///
    /// # Errors
    ///
    /// [`T1Error::InvalidNad`] for `FF`; [`T1Error::InvalidIfs`] for an IFSC of `00` or `FF` (reserved, §11.4.2;
    /// [`Params::from_bytes`] never produces one, but the fields are public). An IFSC of 0 would make every
    /// I-block empty and chained, and the command would never end.
    pub fn new(params: Params, nad: u8) -> Result<Self, T1Error> {
        if nad == NAD_INVALID {
            return Err(T1Error::InvalidNad);
        }
        if params.ifsc == 0x00 || params.ifsc == 0xFF {
            return Err(T1Error::InvalidIfs(params.ifsc));
        }
        Ok(Self {
            nad,
            edc: params.edc,
            initial_ifsc: params.ifsc,
            ifsc: params.ifsc,
            ifsd: DEFAULT_IFS,
            ns: false,
            card_ns: false,
            started: false,
            phase: Phase::Idle,
            last: Last::SResponse,
            sent: 0,
            in_flight: (0, false),
            received: 0,
            failures: 0,
            resync_tries: 0,
            abort_pending: AbortAsk::No,
        })
    }

    /// The current IFSC: the largest information field this side sends.
    #[must_use]
    pub const fn ifsc(&self) -> u8 {
        self.ifsc
    }

    /// The current IFSD: the largest information field this side accepts.
    #[must_use]
    pub const fn ifsd(&self) -> u8 {
        self.ifsd
    }

    /// Asks the engine to abandon the chain in progress: the next time this side would transmit inside a chain
    /// (the next piece of a command that is being chained out, or the R-block that acknowledges a chained
    /// response) it transmits S(ABORT request) instead. The card answers S(ABORT response), after which
    /// [`step`](Self::step) returns [`T1Error::Aborted`] and the engine takes the next command; the next I-block
    /// carries the next N(S) (Annex A scenarios 25 and 28). The request is not retained across commands: [`Event::Start`] clears it, and
    /// it has no effect on a command or a response that is not chained.
    ///
    /// The standard lets "either the transmitter or receiver of a chain" start the abortion, and says an R-block
    /// "may be transmitted depending on whether it is necessary to give back the right to transmit". The
    /// interface device sent the request and the card answered, so the right to transmit is already the
    /// interface device's and the engine sends no R-block, as in Annex A scenarios 25 and 28.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 9, Annex A scenarios 25 and 28 (informative).
    ///
    /// # Errors
    ///
    /// [`T1Error::NoTransaction`] when no command is being sent or received.
    pub fn request_abort(&mut self) -> Result<(), T1Error> {
        match self.phase {
            Phase::Sending | Phase::Receiving => {
                self.abort_pending = AbortAsk::Yes;
                Ok(())
            }
            Phase::Dead => Err(T1Error::NeedsWarmReset),
            _ => Err(T1Error::NoTransaction),
        }
    }

    /// Advances the machine by one event.
    ///
    /// `command` is the command APDU and must be the same slice on every call of one transaction (it is
    /// only read; the engine keeps an offset, not a copy). `tx` receives the block to send and should be 259
    /// bytes. `out` receives the response APDU and grows as I-blocks arrive.
    ///
    /// # Errors
    ///
    /// A [`T1Error`]. Any error other than [`T1Error::Busy`], [`T1Error::NoTransaction`] and the argument
    /// checks of a start event ends the transaction and leaves the engine needing [`Event::StartResynch`]
    /// (or, after [`T1Error::Resynchronised`] and [`T1Error::Aborted`], ready for a new command).
    pub fn step(
        &mut self,
        command: &[u8],
        event: Event<'_>,
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, T1Error> {
        let result = self.dispatch(command, event, tx, out);
        if let Err(e) = result {
            match e {
                T1Error::Busy
                | T1Error::NoTransaction
                | T1Error::NeedsResync
                | T1Error::NeedsWarmReset
                | T1Error::EmptyCommand
                | T1Error::InvalidIfs(_) => {}
                T1Error::Resynchronised | T1Error::Aborted => self.phase = Phase::Idle,
                _ => self.phase = Phase::Failed,
            }
        }
        result
    }

    fn dispatch(
        &mut self,
        command: &[u8],
        event: Event<'_>,
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, T1Error> {
        match event {
            Event::Start => {
                self.can_start()?;
                if command.is_empty() {
                    return Err(T1Error::EmptyCommand);
                }
                self.sent = 0;
                self.received = 0;
                self.failures = 0;
                self.abort_pending = AbortAsk::No;
                self.phase = Phase::Sending;
                self.send_chunk(command, tx)
            }
            Event::StartIfsRequest(ifs) => {
                self.can_start()?;
                if ifs == 0x00 || ifs == 0xFF {
                    return Err(T1Error::InvalidIfs(ifs));
                }
                self.failures = 0;
                self.phase = Phase::Ifs;
                self.send_s_request(SKind::Ifs, ifs, tx)
            }
            Event::StartResynch => {
                match self.phase {
                    Phase::Idle | Phase::Failed => {}
                    Phase::Dead => return Err(T1Error::NeedsWarmReset),
                    _ => return Err(T1Error::Busy),
                }
                self.begin_resync(tx)
            }
            Event::Received(bytes) => {
                self.must_be_running()?;
                match Block::parse(bytes, self.edc) {
                    Ok(block) => self.on_block(block, command, tx, out),
                    Err(BlockError::BadEdc { .. }) => self.fail(Failure::Edc, tx),
                    Err(_) => self.fail(Failure::Other, tx),
                }
            }
            Event::Corrupt => {
                self.must_be_running()?;
                self.fail(Failure::Edc, tx)
            }
            Event::Timeout => {
                self.must_be_running()?;
                self.fail(Failure::Other, tx)
            }
        }
    }

    fn can_start(&self) -> Result<(), T1Error> {
        match self.phase {
            Phase::Idle => Ok(()),
            Phase::Failed => Err(T1Error::NeedsResync),
            Phase::Dead => Err(T1Error::NeedsWarmReset),
            _ => Err(T1Error::Busy),
        }
    }

    fn must_be_running(&self) -> Result<(), T1Error> {
        match self.phase {
            Phase::Idle | Phase::Failed => Err(T1Error::NoTransaction),
            Phase::Dead => Err(T1Error::NeedsWarmReset),
            _ => Ok(()),
        }
    }

    // --- transmitting -------------------------------------------------------------------------

    fn emit(
        &self,
        pcb: Pcb,
        inf: &[u8],
        tx: &mut [u8],
        bwt_multiplier: u8,
    ) -> Result<Step, T1Error> {
        let len = Block {
            nad: self.nad,
            pcb,
            inf,
        }
        .encode_into(self.edc, tx)?;
        Ok(Step::Send {
            len,
            bwt_multiplier,
        })
    }

    /// Sends the next chunk of the command from `self.sent`, at most IFSC bytes.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.2 ("it should divide the information into pieces, each with length less
    /// than or equal to IFSC ... and it should transmit each piece in a block using the chaining function"); rule 5
    /// (`I(N(S), 1)` is part of a chain, `I(N(S), 0)` the last).
    fn send_chunk(&mut self, command: &[u8], tx: &mut [u8]) -> Result<Step, T1Error> {
        let rest = command.get(self.sent..).ok_or(T1Error::CommandChanged)?;
        let len = rest.len().min(usize::from(self.ifsc)).min(MAX_INF_LEN);
        let more = len < rest.len();
        self.last = Last::I;
        self.in_flight = (len, more);
        self.emit(Pcb::I { ns: self.ns, more }, &rest[..len], tx, 1)
    }

    fn resend_i(&mut self, command: &[u8], tx: &mut [u8]) -> Result<Step, T1Error> {
        let (len, more) = self.in_flight;
        let inf = command
            .get(self.sent..self.sent + len)
            .ok_or(T1Error::CommandChanged)?;
        self.last = Last::I;
        self.emit(Pcb::I { ns: self.ns, more }, inf, tx, 1)
    }

    fn send_r(&mut self, code: RCode, tx: &mut [u8]) -> Result<Step, T1Error> {
        self.last = Last::R { code };
        self.emit(
            Pcb::R {
                nr: self.card_ns,
                code,
            },
            &[],
            tx,
            1,
        )
    }

    fn send_s_request(&mut self, kind: SKind, inf: u8, tx: &mut [u8]) -> Result<Step, T1Error> {
        self.last = Last::SRequest { kind, inf };
        let inf = [inf];
        let inf: &[u8] = if kind.has_inf() { &inf } else { &[] };
        self.emit(
            Pcb::S {
                kind,
                response: false,
            },
            inf,
            tx,
            1,
        )
    }

    fn send_s_response(
        &mut self,
        kind: SKind,
        inf: &[u8],
        multiplier: u8,
        tx: &mut [u8],
    ) -> Result<Step, T1Error> {
        self.last = Last::SResponse;
        self.emit(
            Pcb::S {
                kind,
                response: true,
            },
            inf,
            tx,
            multiplier,
        )
    }

    /// Sends S(ABORT request) in place of the transmission the chain called for.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 9, §11.3.3 (INF absent in an S-block managing chain abortion).
    fn start_abort(&mut self, tx: &mut [u8]) -> Result<Step, T1Error> {
        self.abort_pending = AbortAsk::No;
        self.phase = Phase::AbortReq;
        self.failures = 0;
        self.send_s_request(SKind::Abort, 0, tx)
    }

    fn begin_resync(&mut self, tx: &mut [u8]) -> Result<Step, T1Error> {
        self.phase = Phase::Resync;
        self.resync_tries = 1;
        self.failures = 0;
        self.send_s_request(SKind::Resynch, 0, tx)
    }

    // --- receiving ----------------------------------------------------------------------------

    fn on_block(
        &mut self,
        block: Block<'_>,
        command: &[u8],
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, T1Error> {
        // The card's block carries our addresses swapped. Bits 4 and 8 are ignored (§11.3.2.1).
        if sad(block.nad) != dad(self.nad) || dad(block.nad) != sad(self.nad) {
            return self.fail(Failure::Other, tx);
        }
        match block.pcb {
            Pcb::S {
                kind,
                response: false,
            } => self.on_s_request(kind, block.inf, tx),
            Pcb::S {
                kind,
                response: true,
            } => self.on_s_response(kind, block.inf, tx),
            Pcb::R { nr, code } => self.on_r(nr, code, command, tx),
            Pcb::I { ns, more } => self.on_i(ns, more, block.inf, tx, out),
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rules 3 and 4, §11.4.2 (IFS `01` to `FE`), rule 6 (only the
    /// interface device requests RESYNCH), rule 9.
    fn on_s_request(&mut self, kind: SKind, inf: &[u8], tx: &mut [u8]) -> Result<Step, T1Error> {
        if matches!(self.phase, Phase::Ifs | Phase::Resync | Phase::AbortReq) {
            // We are waiting for an answer to our own request; a request from the card is not it.
            return self.fail(Failure::Other, tx);
        }
        match kind {
            SKind::Resynch => self.fail(Failure::Other, tx),
            SKind::Ifs => {
                let ifs = inf[0];
                if ifs == 0x00 || ifs == 0xFF {
                    return self.fail(Failure::Other, tx);
                }
                self.failures = 0;
                self.started = true;
                self.ifsc = ifs;
                self.send_s_response(SKind::Ifs, inf, 1, tx)
            }
            SKind::Wtx => {
                self.failures = 0;
                self.started = true;
                self.send_s_response(SKind::Wtx, inf, inf[0], tx)
            }
            SKind::Abort => {
                self.failures = 0;
                self.started = true;
                self.abort_pending = AbortAsk::No;
                match self.phase {
                    Phase::Sending => {
                        // Our I-block was transmitted, so its N(S) is used up (§11.6.2.1; scenario 27).
                        self.ns = !self.ns;
                        self.phase = Phase::AbortedSend;
                    }
                    Phase::Receiving => self.phase = Phase::AbortedReceive,
                    // The card repeats its request: our response did not reach it (rule 7.3).
                    _ => {}
                }
                self.send_s_response(SKind::Abort, &[], 1, tx)
            }
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.1 ("S(…response) acknowledges S(…request)"), rule 7.3 ("the received
    /// response is not S(… response)" retransmits the request), §11.6.3.2 rule 6.3 and rule 4 (the response
    /// carries "the same INF").
    fn on_s_response(&mut self, kind: SKind, inf: &[u8], tx: &mut [u8]) -> Result<Step, T1Error> {
        let Last::SRequest {
            kind: asked,
            inf: asked_inf,
        } = self.last
        else {
            return self.fail(Failure::Other, tx);
        };
        if kind != asked || (kind.has_inf() && inf[0] != asked_inf) {
            return self.fail(Failure::Other, tx);
        }
        self.started = true;
        self.failures = 0;
        match (self.phase, kind) {
            (Phase::Resync, SKind::Resynch) => {
                self.ns = false;
                self.card_ns = false;
                self.ifsc = self.initial_ifsc;
                self.ifsd = DEFAULT_IFS;
                Err(T1Error::Resynchronised)
            }
            (Phase::AbortReq, SKind::Abort) => {
                // The chain is abandoned. The interface device sent the request and the card answered, so the
                // right to transmit is ours again and no R-block is needed to give it back; N(S) of both sides
                // carries on (Annex A scenarios 25 and 28).
                Err(T1Error::Aborted)
            }
            (Phase::Ifs, SKind::Ifs) => {
                self.ifsd = asked_inf;
                self.phase = Phase::Idle;
                Ok(Step::Done { len: 0 })
            }
            _ => self.fail(Failure::Other, tx),
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.1 ("an R-block where N(R) is different from N(S) of the transmitted
    /// I-block" acknowledges it), rule 2.2, rule 5.
    fn on_r(
        &mut self,
        nr: bool,
        code: RCode,
        command: &[u8],
        tx: &mut [u8],
    ) -> Result<Step, T1Error> {
        if matches!(self.phase, Phase::AbortedSend | Phase::AbortedReceive)
            && nr == self.ns
            && code == RCode::Ack
        {
            // The card gives back the right to transmit (rule 9; scenario 27). An R-block that reports an error
            // is the card's answer to an invalid block (rule 7.1), not that.
            return Err(T1Error::Aborted);
        }
        if self.phase != Phase::Sending {
            return self.fail(Failure::Other, tx);
        }
        let (len, more) = self.in_flight;
        if nr == self.ns {
            // The card asks for this I-block again: it did not take it.
            self.started = true;
            self.failures += 1;
            if self.failures >= MAX_CONSECUTIVE_FAILURES {
                return self.begin_resync(tx);
            }
            return self.resend_i(command, tx);
        }
        if !more {
            // R(N(R)) after the last block is not an acknowledgment of it.
            return self.fail(Failure::Other, tx);
        }
        self.started = true;
        self.failures = 0;
        self.sent += len;
        self.ns = !self.ns;
        if self.abort_pending == AbortAsk::Yes {
            return self.start_abort(tx);
        }
        self.send_chunk(command, tx)
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.1 (an I-block acknowledges our I-block when its N(S) differs from the
    /// previous one; the card's I-blocks are counted on their own), §11.6.2.2 (if M = 1 the receiver transmits
    /// R(N(R)) with N(R) the N(S) of the expected I-block), rule 2.1, §11.6.3.1 (a LEN beyond IFSD is invalid).
    fn on_i(
        &mut self,
        ns: bool,
        more: bool,
        inf: &[u8],
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, T1Error> {
        match (self.phase, self.in_flight) {
            (Phase::AbortedReceive, _) => return self.after_abort(ns, more, inf, tx),
            (Phase::Sending, (len, false)) => {
                if ns != self.card_ns || inf.len() > usize::from(self.ifsd) {
                    return self.fail(Failure::Other, tx);
                }
                // Our last block is acknowledged.
                self.sent += len;
                self.ns = !self.ns;
                self.phase = Phase::Receiving;
            }
            (Phase::Receiving, _) => {
                if ns != self.card_ns || inf.len() > usize::from(self.ifsd) {
                    return self.fail(Failure::Other, tx);
                }
            }
            _ => return self.fail(Failure::Other, tx),
        }
        let needed = self.received + inf.len();
        if needed > out.len() {
            return Err(T1Error::ResponseBufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        out[self.received..needed].copy_from_slice(inf);
        self.received = needed;
        self.started = true;
        self.failures = 0;
        self.card_ns = !self.card_ns;
        if more {
            self.phase = Phase::Receiving;
            if self.abort_pending == AbortAsk::Yes {
                return self.start_abort(tx);
            }
            self.send_r(RCode::Ack, tx)
        } else {
            self.phase = Phase::Idle;
            Ok(Step::Done { len: needed })
        }
    }

    /// The I-block the card sends after it aborted its own chain: counted, acknowledged while it chains, and not
    /// delivered.
    ///
    /// Source: ISO/IEC 7816-3:2006 Annex A scenario 26 (informative), §11.6.2.2.
    fn after_abort(
        &mut self,
        ns: bool,
        more: bool,
        inf: &[u8],
        tx: &mut [u8],
    ) -> Result<Step, T1Error> {
        if ns != self.card_ns || inf.len() > usize::from(self.ifsd) {
            return self.fail(Failure::Other, tx);
        }
        self.failures = 0;
        self.card_ns = !self.card_ns;
        if more {
            self.send_r(RCode::Ack, tx)
        } else {
            Err(T1Error::Aborted)
        }
    }

    // --- error handling -----------------------------------------------------------------------

    /// An invalid block, a timeout or an unexpected block.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rules 7.1 (after an I-block: send R(N(R))), 7.2 (after an R-block:
    /// send it again), 7.3 (after S request: send it again; after S response: send an R-block), 7.4.1 and 7.4.2
    /// (two further attempts, then a warm reset at the start of the protocol or S(RESYNCH request) after it),
    /// 6.4 (three failed S(RESYNCH request) then a warm reset), 7.6 (no answer to the first block: R(0)).
    fn fail(&mut self, why: Failure, tx: &mut [u8]) -> Result<Step, T1Error> {
        if self.phase == Phase::Resync {
            if self.resync_tries >= MAX_RESYNCH_ATTEMPTS {
                self.phase = Phase::Dead;
                return Ok(Step::WarmReset);
            }
            self.resync_tries += 1;
            return self.send_s_request(SKind::Resynch, 0, tx);
        }
        self.failures += 1;
        if self.failures >= MAX_CONSECUTIVE_FAILURES {
            if !self.started {
                self.phase = Phase::Dead;
                return Ok(Step::WarmReset);
            }
            return self.begin_resync(tx);
        }
        match self.last {
            Last::R { code } => self.send_r(code, tx),
            Last::SRequest { kind, inf } => self.send_s_request(kind, inf, tx),
            Last::I | Last::SResponse => {
                let code = match why {
                    Failure::Edc => RCode::EdcOrParity,
                    Failure::Other => RCode::Other,
                };
                self.send_r(code, tx)
            }
        }
    }
}
