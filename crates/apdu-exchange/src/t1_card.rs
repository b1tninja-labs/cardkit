//! The card side of T=1: a sans-IO state machine that answers the interface device's blocks.
//!
//! It reassembles the command APDU from the interface device's I-blocks, hands it to the caller, and divides the
//! response APDU the caller gives back into I-blocks (ISO/IEC 7816-3:2006 §12.3: the APDU is the information
//! field, or the concatenation of chained information fields, unchanged). It does no I/O and keeps no clock. The
//! interface-device side is [`T1Engine`](crate::t1::T1Engine); the two are tested against each other.
//!
//! # Not built
//!
//! * The card's S(IFS request) (rule 4, rule 8): only the interface device's is answered.
//! * Timing: BWT is the interface device's wait, and the card has none to measure. [`CardEvent::RequestWtx`] is
//!   the caller's decision that processing takes longer than BWT.
//! * The card's S(ABORT request): only the interface device's is answered.
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §11.6 (rule numbers are those of §11.6.2.3 and §11.6.3.2).

use apdu_core::t1::{
    Block, BlockError, DEFAULT_IFS, Edc, MAX_INF_LEN, NAD_INVALID, Params, Pcb, RCode, SKind, dad,
    nad, sad,
};

use crate::t1::T1Error;

/// Consecutive invalid blocks the card answers; after them it "remains in reception mode" and sends nothing.
///
/// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 7.4.3 ("If the card fails to receive an error-free block after a
/// second attempt in succession, it remains in reception mode"). The count is the crate's reading: the first
/// failure and the second attempt are both answered.
pub const MAX_ANSWERED_FAILURES: u8 = 2;

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardEvent<'a> {
    /// A block arrived: every byte from NAD to the epilogue, as received.
    Received(&'a [u8]),
    /// Characters arrived but cannot form a block (a character parity error, a framing failure).
    Corrupt,
    /// The response APDU to the command [`CardStep::Command`] reported; it is the `response` argument of
    /// [`T1Card::step`] and must be the same slice on every later call until the response is acknowledged.
    Respond,
    /// The command needs more than BWT: send S(WTX request) with this multiplier of BWT.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 3. The standard gives no range for the multiplier and it is
    /// sent as given.
    RequestWtx(u8),
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardStep {
    /// Send `tx[..len]`, then wait for a block. `drops_command` is set when the block answered an
    /// S(RESYNCH request) or an S(ABORT request): any command or response in progress is abandoned.
    Send {
        /// Bytes of the block in the `tx` buffer.
        len: usize,
        /// The exchange in progress is abandoned.
        drops_command: bool,
    },
    /// A complete command APDU is in `command[..len]`. Process it and report [`CardEvent::Respond`].
    Command {
        /// Bytes of the command APDU.
        len: usize,
    },
    /// Nothing to send: wait for the next block, or for the caller's response.
    Wait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for a command, or the last response was sent and is not yet acknowledged.
    Idle,
    /// The interface device's I-blocks are coming in.
    Receiving,
    /// A complete command was reported; the caller is working on it.
    Executing,
    /// S(WTX request) is outstanding.
    WtxWait,
    /// The response APDU is going out; the block in flight is `Last::I`.
    Sending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    I,
    R { code: RCode },
    SWtxRequest { mult: u8 },
    SResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Edc,
    Other,
}

/// The card side of T=1. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct T1Card {
    edc: Edc,
    initial_ifsc: u8,
    /// The largest information field the card accepts.
    ifsc: u8,
    /// The largest information field the interface device accepts.
    ifsd: u8,
    /// N(S) of the next (or the in-flight) I-block of ours.
    ns: bool,
    /// N(S) the interface device's next I-block must carry; also the N(R) of every R-block we send.
    dev_ns: bool,
    phase: Phase,
    last: Last,
    /// The NAD of the last block received; ours is its swap.
    peer: u8,
    received: usize,
    sent: usize,
    /// Length of the information field of the I-block in flight, and whether it is chained.
    in_flight: (usize, bool),
    failures: u8,
}

impl T1Card {
    /// A new card for the parameters its own Answer-to-Reset gave ([`Params`]): `ifsc` bounds the interface
    /// device's blocks. IFSD starts at 32 and N(S) of both sides at 0.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.2, §11.6.2.1.
    ///
    /// # Errors
    ///
    /// [`T1Error::InvalidIfs`] for an IFSC of `00` or `FF` (reserved, §11.4.2).
    pub fn new(params: Params) -> Result<Self, T1Error> {
        if params.ifsc == 0x00 || params.ifsc == 0xFF {
            return Err(T1Error::InvalidIfs(params.ifsc));
        }
        Ok(Self {
            edc: params.edc,
            initial_ifsc: params.ifsc,
            ifsc: params.ifsc,
            ifsd: DEFAULT_IFS,
            ns: false,
            dev_ns: false,
            phase: Phase::Idle,
            last: Last::SResponse,
            peer: 0,
            received: 0,
            sent: 0,
            in_flight: (0, false),
            failures: 0,
        })
    }

    /// The largest information field the card accepts.
    #[must_use]
    pub const fn ifsc(&self) -> u8 {
        self.ifsc
    }

    /// The largest information field the interface device accepts: the size of the card's chunks.
    #[must_use]
    pub const fn ifsd(&self) -> u8 {
        self.ifsd
    }

    /// Advances the machine by one event.
    ///
    /// `command` receives the command APDU as I-blocks arrive; `response` is the response APDU (read only after
    /// [`CardEvent::Respond`], and the same slice until it is acknowledged); `tx` receives the block to send and
    /// should be 259 bytes.
    ///
    /// # Errors
    ///
    /// [`T1Error::CommandBufferTooSmall`] when the command outgrows `command`; [`T1Error::NoTransaction`] for
    /// [`CardEvent::Respond`] or [`CardEvent::RequestWtx`] when no command is being processed;
    /// [`T1Error::Busy`] for [`CardEvent::Respond`] while S(WTX request) is outstanding;
    /// [`T1Error::CommandChanged`] when `response` is shorter than what was already sent; [`T1Error::Block`]
    /// when `tx` is too small.
    pub fn step(
        &mut self,
        event: CardEvent<'_>,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, T1Error> {
        match event {
            CardEvent::Received(bytes) => match Block::parse(bytes, self.edc) {
                Ok(block) => {
                    if block.nad == NAD_INVALID {
                        return self.fail(Failure::Other, tx);
                    }
                    self.peer = block.nad;
                    self.on_block(block, response, tx, command)
                }
                Err(BlockError::BadEdc { .. }) => self.fail(Failure::Edc, tx),
                Err(_) => self.fail(Failure::Other, tx),
            },
            CardEvent::Corrupt => self.fail(Failure::Edc, tx),
            CardEvent::Respond => match self.phase {
                Phase::Executing => {
                    self.sent = 0;
                    self.phase = Phase::Sending;
                    self.send_chunk(response, tx)
                }
                Phase::WtxWait => Err(T1Error::Busy),
                _ => Err(T1Error::NoTransaction),
            },
            CardEvent::RequestWtx(mult) => {
                if self.phase != Phase::Executing {
                    return Err(T1Error::NoTransaction);
                }
                self.phase = Phase::WtxWait;
                self.send_wtx_request(mult, tx)
            }
        }
    }

    // --- transmitting -------------------------------------------------------------------------

    /// The NAD of a block of ours: the swap of the last block received (§11.3.2.1).
    fn own_nad(&self) -> u8 {
        nad(dad(self.peer), sad(self.peer))
    }

    fn emit(
        &self,
        pcb: Pcb,
        inf: &[u8],
        tx: &mut [u8],
        drops_command: bool,
    ) -> Result<CardStep, T1Error> {
        let len = Block {
            nad: self.own_nad(),
            pcb,
            inf,
        }
        .encode_into(self.edc, tx)?;
        Ok(CardStep::Send { len, drops_command })
    }

    /// Sends the next chunk of the response from `self.sent`, at most IFSD bytes.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.2, rule 5.
    fn send_chunk(&mut self, response: &[u8], tx: &mut [u8]) -> Result<CardStep, T1Error> {
        let rest = response.get(self.sent..).ok_or(T1Error::CommandChanged)?;
        let len = rest.len().min(usize::from(self.ifsd)).min(MAX_INF_LEN);
        let more = len < rest.len();
        self.last = Last::I;
        self.in_flight = (len, more);
        self.emit(Pcb::I { ns: self.ns, more }, &rest[..len], tx, false)
    }

    fn resend_i(&mut self, response: &[u8], tx: &mut [u8]) -> Result<CardStep, T1Error> {
        let (len, more) = self.in_flight;
        let inf = response
            .get(self.sent..self.sent + len)
            .ok_or(T1Error::CommandChanged)?;
        self.last = Last::I;
        self.emit(Pcb::I { ns: self.ns, more }, inf, tx, false)
    }

    fn send_r(&mut self, code: RCode, tx: &mut [u8]) -> Result<CardStep, T1Error> {
        self.last = Last::R { code };
        self.emit(
            Pcb::R {
                nr: self.dev_ns,
                code,
            },
            &[],
            tx,
            false,
        )
    }

    fn send_wtx_request(&mut self, mult: u8, tx: &mut [u8]) -> Result<CardStep, T1Error> {
        self.last = Last::SWtxRequest { mult };
        self.emit(
            Pcb::S {
                kind: SKind::Wtx,
                response: false,
            },
            &[mult],
            tx,
            false,
        )
    }

    fn send_s_response(
        &mut self,
        kind: SKind,
        inf: &[u8],
        drops_command: bool,
        tx: &mut [u8],
    ) -> Result<CardStep, T1Error> {
        self.last = Last::SResponse;
        self.emit(
            Pcb::S {
                kind,
                response: true,
            },
            inf,
            tx,
            drops_command,
        )
    }

    // --- receiving ----------------------------------------------------------------------------

    fn on_block(
        &mut self,
        block: Block<'_>,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, T1Error> {
        match block.pcb {
            Pcb::S {
                kind,
                response: false,
            } => self.on_s_request(kind, block.inf, tx),
            Pcb::S {
                kind,
                response: true,
            } => self.on_s_response(kind, block.inf, tx),
            Pcb::R { nr, .. } => self.on_r(nr, response, tx),
            Pcb::I { ns, more } => self.on_i(ns, more, block.inf, tx, command),
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 4 (the card acknowledges S(IFS request) with the same INF and
    /// assumes the new IFSD), §11.4.2 (IFS `01` to `FE`), §11.6.3.2 rule 6 (S(RESYNCH request) is answered by
    /// S(RESYNCH response)), rules 6.3 and 6.5 (the protocol is initiated and the previous block is assumed not
    /// received), rule 9 (S(ABORT request) is answered by S(ABORT response)). The card never sends S(IFS
    /// response) for WTX: S(WTX request) comes from the card only (rule 3).
    fn on_s_request(
        &mut self,
        kind: SKind,
        inf: &[u8],
        tx: &mut [u8],
    ) -> Result<CardStep, T1Error> {
        match kind {
            SKind::Ifs => {
                let ifs = inf[0];
                if ifs == 0x00 || ifs == 0xFF || self.phase == Phase::WtxWait {
                    return self.fail(Failure::Other, tx);
                }
                self.failures = 0;
                self.ifsd = ifs;
                self.send_s_response(SKind::Ifs, inf, false, tx)
            }
            SKind::Resynch => {
                self.failures = 0;
                self.ns = false;
                self.dev_ns = false;
                self.ifsc = self.initial_ifsc;
                self.ifsd = DEFAULT_IFS;
                self.reset_transaction();
                self.send_s_response(SKind::Resynch, &[], true, tx)
            }
            SKind::Abort => {
                self.failures = 0;
                // The I-block of an aborted response was transmitted, so its N(S) is used up (§11.6.2.1: the
                // value alternates after transmitting each I-block; Annex A scenarios 27 and 28).
                if self.phase == Phase::Sending {
                    self.ns = !self.ns;
                }
                self.reset_transaction();
                self.send_s_response(SKind::Abort, &[], true, tx)
            }
            // Only the card requests a waiting time extension.
            SKind::Wtx => self.fail(Failure::Other, tx),
        }
    }

    fn reset_transaction(&mut self) {
        self.phase = Phase::Idle;
        self.received = 0;
        self.sent = 0;
        self.in_flight = (0, false);
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 3 (the interface device acknowledges S(WTX request) with the
    /// same INF), §11.6.3.2 rule 7.3.
    fn on_s_response(
        &mut self,
        kind: SKind,
        inf: &[u8],
        tx: &mut [u8],
    ) -> Result<CardStep, T1Error> {
        match (self.phase, self.last, kind) {
            (Phase::WtxWait, Last::SWtxRequest { mult }, SKind::Wtx) if inf[0] == mult => {
                self.failures = 0;
                self.phase = Phase::Executing;
                Ok(CardStep::Wait)
            }
            _ => self.fail(Failure::Other, tx),
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.1 ("an R-block where N(R) is different from N(S) of the transmitted
    /// I-block" acknowledges it), rule 2.2, rule 5, §11.6.3.2 rule 7.1 (the interface device's R-block with N(R)
    /// equal to our N(S) asks for the I-block again).
    fn on_r(&mut self, nr: bool, response: &[u8], tx: &mut [u8]) -> Result<CardStep, T1Error> {
        match self.phase {
            Phase::Sending => {
                let (len, more) = self.in_flight;
                self.failures = 0;
                if nr == self.ns {
                    return self.resend_i(response, tx);
                }
                if !more {
                    // R(N(R)) after the last block is not an acknowledgment of it.
                    return self.fail(Failure::Other, tx);
                }
                self.sent += len;
                self.ns = !self.ns;
                self.send_chunk(response, tx)
            }
            _ => self.fail(Failure::Other, tx),
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.1 (the interface device's I-blocks are counted on their own; an I-block
    /// acknowledges our I-block when its N(S) differs from the previous one), §11.6.2.2 (if M = 1 the receiver
    /// transmits R(N(R)) with N(R) the N(S) of the expected I-block), rule 2.1, §11.6.3.1 (a LEN beyond IFSC is
    /// invalid).
    fn on_i(
        &mut self,
        ns: bool,
        more: bool,
        inf: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, T1Error> {
        if ns != self.dev_ns || inf.len() > usize::from(self.ifsc) {
            return self.fail(Failure::Other, tx);
        }
        // The last block of our response is acknowledged by the next command; nothing is changed until that
        // command's block is known to fit.
        let (acknowledges, start) = match (self.phase, self.in_flight) {
            (Phase::Idle | Phase::Receiving, _) => (false, self.received),
            (Phase::Sending, (_, false)) => (true, 0),
            _ => return self.fail(Failure::Other, tx),
        };
        let needed = start + inf.len();
        if needed > command.len() {
            return Err(T1Error::CommandBufferTooSmall {
                needed,
                available: command.len(),
            });
        }
        command[start..needed].copy_from_slice(inf);
        if acknowledges {
            self.sent += self.in_flight.0;
            self.ns = !self.ns;
        }
        self.received = needed;
        self.failures = 0;
        self.dev_ns = !self.dev_ns;
        if more {
            self.phase = Phase::Receiving;
            self.send_r(RCode::Ack, tx)
        } else {
            self.phase = Phase::Executing;
            Ok(CardStep::Command { len: needed })
        }
    }

    // --- error handling -----------------------------------------------------------------------

    /// An invalid block or an unexpected one.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 7.1 (after an I-block: send R(N(R)) for the expected I-block),
    /// 7.2 (after an R-block: send it again), 7.3 (after S request: send it again; after S response: send an
    /// R-block), 7.4.3 (after the second attempt in succession the card remains in reception mode), 7.5 (an
    /// invalid first block is answered with R(0): N(R) is 0 before any I-block was accepted).
    fn fail(&mut self, why: Failure, tx: &mut [u8]) -> Result<CardStep, T1Error> {
        // While the command runs the card has nothing to answer with: the interface device's time-out R-block
        // (rule 7.1 from its side) is waited out, and is not counted against the blocks that follow.
        if self.phase == Phase::Executing {
            return Ok(CardStep::Wait);
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures > MAX_ANSWERED_FAILURES {
            return Ok(CardStep::Wait);
        }
        match self.last {
            Last::R { code } => self.send_r(code, tx),
            Last::SWtxRequest { mult } => self.send_wtx_request(mult, tx),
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
