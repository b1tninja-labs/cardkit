//! The card side of T=1: a sans-IO state machine that answers the interface device's blocks.
//!
//! It reassembles the command APDU from the interface device's I-blocks, hands it to the caller, and divides the
//! response APDU the caller gives back into I-blocks (ISO/IEC 7816-3:2006 §12.3: the APDU is the information
//! field, or the concatenation of chained information fields, unchanged). It does no I/O and keeps no clock. The
//! interface-device side is [`T1Engine`](crate::t1::T1Engine); the two are tested against each other.
//!
//! # Turns inside a chain
//!
//! By default the card answers at once inside a chain: a chained I-block is acknowledged, and an R-block releases
//! the next piece of the response. [`T1Card::set_chain_turns`] makes it stop first: the step is
//! [`CardStep::Wait`] with [`T1Card::chain_turn`] set, the caller may ask for [`CardEvent::RequestIfs`] or (inside a
//! chained command only) [`CardEvent::RequestWtx`], and [`CardEvent::Respond`] sends the block that was held.
//!
//! # Not built
//!
//! * S(WTX request) while the card sends a chain: rule 3 gives it for processing a received I-block.
//! * Timing: BWT is the interface device's wait, and the card has none to measure. [`CardEvent::RequestWtx`] is
//!   the caller's decision that processing takes longer than BWT.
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

/// Times the card repeats its S(IFS request) after an invalid block.
///
/// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 8 ("it retransmits a maximum of one more S(IFS request)").
pub const MAX_IFS_RETRANSMISSIONS: u8 = 1;

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardEvent<'a> {
    /// A block arrived: every byte from NAD to the epilogue, as received.
    Received(&'a [u8]),
    /// Characters arrived but cannot form a block (a character parity error, a framing failure).
    Corrupt,
    /// The response APDU to the command [`CardStep::Command`] reported; it is the `response` argument of
    /// [`T1Card::step`] and must be the same slice on every later call until the response is acknowledged.
    ///
    /// In a turn inside a chain ([`T1Card::chain_turn`]) it sends the block that was held: the R-block of a chained
    /// command (`response` is not read), or the next piece of the response already given.
    Respond,
    /// The command needs more than BWT: send S(WTX request) with this multiplier of BWT. Also taken in a turn
    /// inside a chained command, for the piece just received; not in a turn inside a chained response.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 3. The standard gives no range for the multiplier and it is
    /// sent as given.
    RequestWtx(u8),
    /// Offer a new IFSC (1 to 254): send S(IFS request) while a command is being processed, or in a turn inside a
    /// chain. The card takes the
    /// new IFSC when S(IFS response) with the same INF arrives. After an invalid reply the request is sent once
    /// more, and after a second the card only listens.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 4, §11.6.3.2 rule 8, §11.4.2.
    RequestIfs(u8),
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
    /// Nothing to send: wait for the next block, or for the caller's response (also when the caller has a turn
    /// inside a chain, [`T1Card::chain_turn`]).
    Wait,
    /// The interface device answered the card's S(ABORT request) for a chained response
    /// ([`T1Card::request_abort`]): the rest of that response is dropped and the card has the right to transmit.
    /// Report [`CardEvent::Respond`] with what to send in its place (the engine of this crate discards it).
    ///
    /// Source: ISO/IEC 7816-3:2006 Annex A scenario 26 (informative).
    Aborted,
}

/// Where in a chain the card has stopped for the caller ([`T1Card::set_chain_turns`]).
///
/// Source: ISO/IEC 7816-3:2006 §11.6.2.2, §11.6.2.3 rules 3, 4 and 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainTurn {
    /// A chained I-block of the command arrived and its R-block is held.
    Command {
        /// Bytes of the command APDU so far, in `command[..received]`.
        received: usize,
    },
    /// The R-block for a piece of the response arrived and the next I-block is held.
    Response {
        /// Bytes of the response APDU the interface device has acknowledged.
        sent: usize,
    },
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
    /// S(IFS request) is outstanding.
    IfsWait,
    /// S(ABORT request) is outstanding for a chained response of ours.
    AbortSend,
    /// S(ABORT request) is outstanding for a chain of the interface device's.
    AbortReceive,
    /// The response APDU is going out; the block in flight is `Last::I`.
    Sending,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Last {
    I,
    R { code: RCode },
    SWtxRequest { mult: u8 },
    SIfsRequest { ifs: u8 },
    SAbortRequest,
    SResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Edc,
    Other,
}

/// Whether the card stops for its caller inside a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Turns {
    Never,
    Offered,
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
    /// [`T1Card::request_abort`] was called: the next transmission inside a chain is S(ABORT request).
    abort_pending: bool,
    /// [`T1Card::set_chain_turns`].
    chain_turns: Turns,
    /// The turn the caller has inside a chain; the phase is `Executing` (or a request's) while it lasts.
    turn: Option<ChainTurn>,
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
            abort_pending: false,
            chain_turns: Turns::Never,
            turn: None,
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

    /// Asks the card to abandon the chain in progress: the next time it would transmit inside a chain (the R-block
    /// that acknowledges a chained command, or the next piece of a chained response) it sends S(ABORT request)
    /// instead. Once S(ABORT response) arrives, a receiving card sends R(N(R)) to give back the right to transmit
    /// and drops the command; a transmitting card reports [`CardStep::Aborted`] and sends what the caller gives it.
    /// The request lapses when the chain ends before the card's next turn inside it.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 9, Annex A scenarios 26 and 27 (informative).
    ///
    /// # Errors
    ///
    /// [`T1Error::NoTransaction`] when no command is being received and no response sent.
    pub fn request_abort(&mut self) -> Result<(), T1Error> {
        match (self.phase, self.turn) {
            (Phase::Receiving | Phase::Sending, _) | (Phase::Executing, Some(_)) => {
                self.abort_pending = true;
                Ok(())
            }
            _ => Err(T1Error::NoTransaction),
        }
    }

    /// Makes the card stop inside a chain before it transmits, so the caller can send S(WTX request) or
    /// S(IFS request) first. Off by default. The setting is the caller's and survives a resynchronisation.
    ///
    /// A card stopped like this still owes its block within BWT (§11.4.3): the caller answers at once, or asks
    /// for more time where it may.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rules 3 and 4.
    pub const fn set_chain_turns(&mut self, on: bool) {
        self.chain_turns = if on { Turns::Offered } else { Turns::Never };
    }

    /// The turn the caller has inside a chain, if any: set from the step that stopped until the held block goes
    /// out ([`CardEvent::Respond`]) or the chain is dropped.
    #[must_use]
    pub const fn chain_turn(&self) -> Option<ChainTurn> {
        self.turn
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
    /// [`CardEvent::Respond`], [`CardEvent::RequestWtx`] or [`CardEvent::RequestIfs`] when no command is being
    /// processed; [`T1Error::InvalidIfs`] for [`CardEvent::RequestIfs`] with `00` or `FF`;
    /// [`T1Error::Busy`] for [`CardEvent::Respond`] while a request of the card is outstanding;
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
                Phase::Executing if self.turn.is_some() => self.end_turn(response, tx),
                Phase::Executing => {
                    self.abort_pending = false;
                    self.sent = 0;
                    self.phase = Phase::Sending;
                    self.send_chunk(response, tx)
                }
                Phase::WtxWait | Phase::IfsWait | Phase::AbortSend => Err(T1Error::Busy),
                _ => Err(T1Error::NoTransaction),
            },
            CardEvent::RequestWtx(mult) => {
                if self.phase != Phase::Executing
                    || matches!(self.turn, Some(ChainTurn::Response { .. }))
                {
                    return Err(T1Error::NoTransaction);
                }
                self.phase = Phase::WtxWait;
                self.send_wtx_request(mult, tx)
            }
            CardEvent::RequestIfs(ifs) => {
                if self.phase != Phase::Executing {
                    return Err(T1Error::NoTransaction);
                }
                if ifs == 0x00 || ifs == 0xFF {
                    return Err(T1Error::InvalidIfs(ifs));
                }
                self.phase = Phase::IfsWait;
                self.failures = 0;
                self.send_ifs_request(ifs, tx)
            }
        }
    }

    /// Sends the block held for the caller's turn, or the S(ABORT request) asked for in its place.
    fn end_turn(&mut self, response: &[u8], tx: &mut [u8]) -> Result<CardStep, T1Error> {
        match self.turn.take() {
            Some(ChainTurn::Command { .. }) => self.acknowledge_piece(tx),
            _ => self.next_piece(response, tx),
        }
    }

    /// What follows a chained I-block of the command: R(N(R)), or S(ABORT request).
    fn acknowledge_piece(&mut self, tx: &mut [u8]) -> Result<CardStep, T1Error> {
        if self.abort_pending {
            self.phase = Phase::AbortReceive;
            self.send_abort_request(tx)
        } else {
            self.phase = Phase::Receiving;
            self.send_r(RCode::Ack, tx)
        }
    }

    /// What follows the R-block that acknowledged a piece of the response: the next piece, or S(ABORT request).
    fn next_piece(&mut self, response: &[u8], tx: &mut [u8]) -> Result<CardStep, T1Error> {
        if self.abort_pending {
            self.phase = Phase::AbortSend;
            self.send_abort_request(tx)
        } else {
            self.phase = Phase::Sending;
            self.send_chunk(response, tx)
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

    fn send_ifs_request(&mut self, ifs: u8, tx: &mut [u8]) -> Result<CardStep, T1Error> {
        self.last = Last::SIfsRequest { ifs };
        self.emit(
            Pcb::S {
                kind: SKind::Ifs,
                response: false,
            },
            &[ifs],
            tx,
            false,
        )
    }

    /// Sends S(ABORT request), which has no INF (§11.3.3), in place of the transmission the chain called for.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.6.3.2 rule 9.
    fn send_abort_request(&mut self, tx: &mut [u8]) -> Result<CardStep, T1Error> {
        self.abort_pending = false;
        self.last = Last::SAbortRequest;
        self.emit(
            Pcb::S {
                kind: SKind::Abort,
                response: false,
            },
            &[],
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
                let requesting = matches!(
                    self.phase,
                    Phase::WtxWait | Phase::IfsWait | Phase::AbortSend | Phase::AbortReceive
                );
                if ifs == 0x00 || ifs == 0xFF || requesting {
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
        self.abort_pending = false;
        self.turn = None;
    }

    /// Source: ISO/IEC 7816-3:2006 §11.6.2.3 rule 4 (the card's S(IFS request) is acknowledged with the same INF),
    /// §11.6.3.2 rule 9 and Annex A scenarios 26 and 27 (what follows S(ABORT response)), §11.6.2.3 rule 3 (the interface device acknowledges S(WTX request) with the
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
            (Phase::IfsWait, Last::SIfsRequest { ifs }, SKind::Ifs) if inf[0] == ifs => {
                self.failures = 0;
                self.ifsc = ifs;
                self.phase = Phase::Executing;
                Ok(CardStep::Wait)
            }
            (Phase::AbortSend, Last::SAbortRequest, SKind::Abort) => {
                // The card was transmitting the chain, and carries on with its next I-block (scenario 26).
                self.failures = 0;
                self.sent = 0;
                self.in_flight = (0, false);
                self.phase = Phase::Executing;
                Ok(CardStep::Aborted)
            }
            (Phase::AbortReceive, Last::SAbortRequest, SKind::Abort) => {
                // The card was receiving the chain: R(N(R)) gives back the right to transmit (scenario 27).
                self.failures = 0;
                self.reset_transaction();
                Ok(match self.send_r(RCode::Ack, tx)? {
                    CardStep::Send { len, .. } => CardStep::Send {
                        len,
                        drops_command: true,
                    },
                    other => other,
                })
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
                if self.chain_turns == Turns::Offered && !self.abort_pending {
                    self.phase = Phase::Executing;
                    self.turn = Some(ChainTurn::Response { sent: self.sent });
                    return Ok(CardStep::Wait);
                }
                self.next_piece(response, tx)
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
            // A request to abort the response lapses with its chain.
            self.abort_pending = false;
            self.sent += self.in_flight.0;
            self.ns = !self.ns;
        }
        self.received = needed;
        self.failures = 0;
        self.dev_ns = !self.dev_ns;
        if more && self.chain_turns == Turns::Offered && !self.abort_pending {
            self.phase = Phase::Executing;
            self.turn = Some(ChainTurn::Command { received: needed });
            Ok(CardStep::Wait)
        } else if more {
            self.acknowledge_piece(tx)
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
    /// invalid first block is answered with R(0): N(R) is 0 before any I-block was accepted), rule 8 (S(IFS
    /// request) is retransmitted once, and after the second failure the card remains in reception mode).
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
            Last::SIfsRequest { .. } if self.failures > MAX_IFS_RETRANSMISSIONS => {
                Ok(CardStep::Wait)
            }
            Last::SIfsRequest { ifs } => self.send_ifs_request(ifs, tx),
            Last::SAbortRequest => self.send_abort_request(tx),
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
