//! The card side of T=0: a sans-IO state machine that reads the interface device's command TPDUs character by
//! character and answers with procedure bytes, data and status bytes.
//!
//! It hands the caller a command APDU, takes back a response APDU and maps it onto the response TPDUs of
//! ISO/IEC 7816-3:2006 §12.2: `61xx` and GET RESPONSE where response data follows command data, `6Cxx` where a
//! command that fetches data asked for more than there is. It does no I/O, keeps no clock and allocates nothing:
//! every buffer is the caller's. The interface-device side is [`T0Engine`](crate::t0::T0Engine) and
//! [`T0Driver`](crate::t0_driver::T0Driver); the two sides are tested against each other.
//!
//! # The direction of transfer
//!
//! Both sides know a priori whether a command takes data in or gives data out (§10.3.1), and the header does not
//! say: `P3` is Lc or Le depending on it. The engine cannot know it, so after a header it stops with
//! [`CardStep::Header`] and the caller answers [`CardEvent::Transfer`] or [`CardEvent::Refuse`]. GET RESPONSE is
//! the exception: §12.2.5 and §12.2.6 make it fetch data, and the engine does not ask.
//!
//! | [`Transfer`] | `P3` | command APDU handed over | cases of §12.1.3 |
//! |---|---|---|---|
//! | `Outgoing` | Ne, `00` is 256 | `CLA INS P1 P2 P3` | 2S |
//! | `Incoming` | Nc | `CLA INS P1 P2`, and with Nc above 0 `P3 data` | 1, 3S |
//! | `IncomingThenOutgoing` | Nc | the same, followed with Nc above 0 by Le `00` | 1, 4S |
//!
//! The Le of a case 4S command never reaches the card (§12.2.5 cuts it off), so the card supplies `00`: it takes
//! up to 256 response bytes from the application and lets GET RESPONSE choose how many go out.
//!
//! # What becomes of the response APDU
//!
//! * No data: `SW1 SW2` alone. After `IncomingThenOutgoing` a `9000` also leaves the card ready for the GET
//!   RESPONSE that case 4S.2 lets the interface device send; it gets `9000` and no data.
//! * `SW1` `64` to `6F`: the process was aborted and has no data field (ISO/IEC 7816-4:2005 §5.1.3), so any
//!   data given is not sent.
//! * Data after `Incoming` or `IncomingThenOutgoing`: `61xx` (§12.2.5 case 4S.3), and the data goes out in answer
//!   to GET RESPONSE. A warning or any other status of the application follows the last byte (§12.2.1, Table 14:
//!   warnings not before the last response TPDU). `9000` with GET RESPONSE `P3 = Ne` (case 4S.2) is not used:
//!   the card does not know Ne.
//! * Data after `Outgoing`, Ne bytes of it: `INS`, the data, `SW1 SW2` (case 2S.1). Fewer than Ne: `6Cxx` (case
//!   2S.3), and the same command with `P3 = SW2` gets the data without the application running again. More than
//!   Ne: the first Ne bytes and `61xx`.
//!
//! While data is held, GET RESPONSE with the CLA of the command it came from is served here, `P3` below what is
//! left getting that many bytes and `61xx`, `P3` above it `6Cxx`; P1 P2 other than `0000` get `6A86` and the data
//! stays. Data held for a `6Cxx` is fetched only by the same header with `P3 = SW2` (§12.2.3 case 2S.3). Any
//! other header drops the data and is a new command. With nothing held, GET RESPONSE goes to the application
//! like any command that fetches data, so an application that divides a long response itself (`61xx` as its own
//! status) is asked for the rest.
//!
//! An application that said `61xx` counts the bytes it handed over as delivered. So once held bytes are dropped,
//! the card answers every GET RESPONSE `6985` itself until a command has reached the application, which gives up
//! its own remainder then: the header that dropped them may be one it never sees (CLA `FF`, INS `6X` or `9X`,
//! [`CardEvent::Refuse`]).
//!
//! GET RESPONSE has the CLA of its command (ISO/IEC 7816-4:2005 §5.1.3). One with another CLA, such as the
//! fixed class of [`GetResponseCla::Fixed`](crate::GetResponseCla::Fixed) after a command with another, is such
//! another header: it drops the data and gets `6985`.
//!
//! # Not built
//!
//! * Extended lengths through ENVELOPE (§12.2.7, §12.2.8): see the roadmap. An ENVELOPE is handed to the
//!   application like any other command.
//! * The one-byte ACK `INS xor FF` (§10.3.3): the card always acknowledges all the data with `INS`.
//! * Character-level duties (parity error signal and repetition, §7.3; guard time; the card's waiting time,
//!   §10.2): the caller's. [`CardEvent::Null`] sends the NULL byte that asks for more time.
//! * PPS: a first byte `FF` is read as the invalid CLA it is under T=0.
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §10.3 and §12.2.

use core::fmt;

use apdu_core::{GET_RESPONSE_INS, StatusWord};

use crate::t0::{HEADER_LEN, NULL_BYTE};

/// The longest thing the card sends at once: the ACK, 256 data bytes, `SW1 SW2`.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.2, §10.3.3.
pub const TX_LEN: usize = 259;

/// The longest command APDU the card hands over: header, Lc, 255 data bytes, Le.
///
/// Source: ISO/IEC 7816-3:2006 §12.1.3 (case 4S).
pub const MAX_COMMAND_LEN: usize = 261;

/// `6E 00`: the answer to the CLA `FF`, which §10.3.2 makes invalid.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.4 (note: CLA not supported).
const CLA_NOT_SUPPORTED: StatusWord = StatusWord(0x6E00);
/// `6D 00`: the answer to an INS `6X` or `9X`, which §10.3.2 makes invalid and no ACK could repeat.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.4 (note), §12.2.1, Table 14.
const INS_NOT_SUPPORTED: StatusWord = StatusWord(0x6D00);
/// `6A 86`: the answer to a GET RESPONSE with another P1 P2 than `0000` while data is held.
///
/// Source: ISO/IEC 7816-4:2005 §7.6.1, Table 81 (`0000`; `6A86` among its status words), §5.1.3, Table 6.
const INCORRECT_P1_P2: StatusWord = StatusWord(0x6A86);
/// `69 85`: the answer to GET RESPONSE after held bytes were dropped.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 6 (conditions of use not satisfied). Its use here is this crate's.
const CONDITIONS_NOT_SATISFIED: StatusWord = StatusWord(0x6985);

/// Which way the data bytes of a command go. See the [module documentation](self).
///
/// Source: ISO/IEC 7816-3:2006 §10.3.1, §12.1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// Data comes in and none is expected back (cases 1 and 3S).
    Incoming,
    /// Data comes in and the response may carry data (case 4S): the command is handed over with Le `00`.
    IncomingThenOutgoing,
    /// Data goes out (case 2S).
    Outgoing,
}

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardEvent {
    /// One character arrived, after any repetition the parity rules of §7.3 needed.
    Character(u8),
    /// The answer to [`CardStep::Header`]: how the command with that header moves its data.
    Transfer(Transfer),
    /// The answer to [`CardStep::Header`] that ends the command with `SW1 SW2` before any data moves, as the
    /// card may at any procedure byte (§10.3.3): an instruction the application does not know, whose direction
    /// it cannot name.
    Refuse(StatusWord),
    /// The response APDU to the command [`CardStep::Command`] reported is ready: it is the `response` argument
    /// of [`T0Card::step`].
    Respond,
    /// The command takes longer than the waiting time: send the NULL byte `60` (§10.3.3). Taken after a header
    /// and while a command is being processed.
    Null,
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardStep {
    /// Wait for the next character.
    Receive,
    /// A command header arrived: answer [`CardEvent::Transfer`] or [`CardEvent::Refuse`].
    Header([u8; HEADER_LEN]),
    /// A complete command APDU is in `command[..len]`. Process it and report [`CardEvent::Respond`].
    Command {
        /// Bytes of the command APDU.
        len: usize,
    },
    /// Send `tx[..len]`, then wait: for characters, or after a NULL byte for the caller's own answer.
    Send {
        /// Bytes in the `tx` buffer.
        len: usize,
    },
}

/// Why an event was refused. The state of the card does not change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardError {
    /// A character arrived while the card has the turn: the protocol is half-duplex.
    UnexpectedCharacter(u8),
    /// [`CardEvent::Transfer`] or [`CardEvent::Refuse`] with no header waiting.
    NoHeader,
    /// [`CardEvent::Respond`] with no command being processed, or [`CardEvent::Null`] with neither a header nor
    /// a command waiting.
    NoCommand,
    /// `command` cannot hold the command APDU ([`MAX_COMMAND_LEN`] always does).
    CommandBufferTooSmall {
        /// Bytes needed.
        needed: usize,
        /// Bytes the buffer has.
        available: usize,
    },
    /// `tx` cannot hold what is to be sent ([`TX_LEN`] always does).
    TxBufferTooSmall {
        /// Bytes needed.
        needed: usize,
        /// Bytes the buffer has.
        available: usize,
    },
    /// The response APDU has no room for `SW1 SW2`.
    ResponseTooShort(usize),
    /// A status word that is no procedure byte and `SW2`: `SW1` must be `6X` or `9X` and not `60`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.3.3.
    InvalidStatus(StatusWord),
    /// The response APDU is not as long as the one the held data came from.
    ResponseChanged,
}

impl fmt::Display for CardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnexpectedCharacter(b) => write!(f, "character {b:02X} out of turn"),
            Self::NoHeader => f.write_str("no header is waiting"),
            Self::NoCommand => f.write_str("no command is waiting"),
            Self::CommandBufferTooSmall { needed, available } => {
                write!(f, "command of {needed} bytes does not fit {available}")
            }
            Self::TxBufferTooSmall { needed, available } => {
                write!(f, "{needed} bytes to send do not fit {available}")
            }
            Self::ResponseTooShort(n) => write!(f, "a response APDU of {n} bytes has no status"),
            Self::InvalidStatus(sw) => write!(f, "{:04X} cannot be sent as SW1 SW2", sw.0),
            Self::ResponseChanged => f.write_str("the response APDU is not the one that was held"),
        }
    }
}

impl core::error::Error for CardError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// This many bytes of the header have arrived.
    Header(usize),
    /// The caller is to say how the command moves its data.
    Classify,
    /// The ACK is out and the data is coming in: `got` of `P3` bytes are in the command buffer.
    Data { got: usize, with_le: bool },
    /// The caller has the command; `case_4` when it had data and may return data.
    Executing { outgoing: bool, case_4: bool },
}

/// Which header may fetch the held data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retrieval {
    /// GET RESPONSE with this CLA.
    GetResponse { cla: u8 },
    /// The command that was answered `6Cxx`, again: the same header with `P3 = SW2`.
    Reissue([u8; HEADER_LEN]),
}

/// Response data the interface device has yet to fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    by: Retrieval,
    sent: usize,
    total: usize,
    sw: StatusWord,
}

/// The card side of T=0. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct T0Card {
    phase: Phase,
    header: [u8; HEADER_LEN],
    held: Option<Held>,
    /// Held bytes were dropped unfetched and the application has had no command since.
    dropped: bool,
}

impl Default for T0Card {
    fn default() -> Self {
        Self::new()
    }
}

impl T0Card {
    /// A card that waits for a command header.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Header(0),
            header: [0; HEADER_LEN],
            held: None,
            dropped: false,
        }
    }

    /// Returns to the state after a card reset: any command and any held data are dropped.
    pub const fn reset(&mut self) {
        *self = Self::new();
    }

    /// The number of response bytes held for the interface device to fetch.
    #[must_use]
    pub const fn held_len(&self) -> usize {
        match self.held {
            Some(h) => h.total - h.sent,
            None => 0,
        }
    }

    /// Advances the machine by one event.
    ///
    /// `response` is the response APDU, data then `SW1 SW2`. It is read on [`CardEvent::Respond`] and, while
    /// [`held_len`](Self::held_len) is not 0, on later characters, so it must stay the same until the next
    /// [`CardStep::Header`] or [`CardStep::Command`]. `tx` receives the bytes to send ([`TX_LEN`]) and
    /// `command` the command APDU ([`MAX_COMMAND_LEN`]); `command` must be the same buffer for the whole of a
    /// command.
    ///
    /// # Errors
    ///
    /// A [`CardError`], with the state as it was.
    pub fn step(
        &mut self,
        event: CardEvent,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
        match event {
            CardEvent::Character(byte) => match self.phase {
                Phase::Header(got) => self.on_header(got, byte, response, tx, command),
                Phase::Data { got, with_le } => self.on_data(got, with_le, byte, command),
                Phase::Classify | Phase::Executing { .. } => {
                    Err(CardError::UnexpectedCharacter(byte))
                }
            },
            CardEvent::Transfer(transfer) => {
                if self.phase != Phase::Classify {
                    return Err(CardError::NoHeader);
                }
                self.transfer(transfer, tx, command)
            }
            CardEvent::Refuse(sw) => {
                if self.phase != Phase::Classify {
                    return Err(CardError::NoHeader);
                }
                self.status(sw, tx)
            }
            CardEvent::Respond => {
                let Phase::Executing { outgoing, case_4 } = self.phase else {
                    return Err(CardError::NoCommand);
                };
                self.respond(outgoing, case_4, response, tx)
            }
            CardEvent::Null => {
                if !matches!(self.phase, Phase::Classify | Phase::Executing { .. }) {
                    return Err(CardError::NoCommand);
                }
                room(tx, 1)?[0] = NULL_BYTE;
                Ok(CardStep::Send { len: 1 })
            }
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §10.3.2 (the header; CLA `FF`, INS `6X` and `9X` invalid), §12.2.5 (GET
    /// RESPONSE).
    fn on_header(
        &mut self,
        got: usize,
        byte: u8,
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
        let mut header = self.header;
        header[got] = byte;
        if got + 1 < HEADER_LEN {
            self.header = header;
            self.phase = Phase::Header(got + 1);
            return Ok(CardStep::Receive);
        }
        let [cla, ins, p1, p2, p3] = header;
        if let Some(held) = self.held {
            let fetch = match held.by {
                Retrieval::GetResponse { cla: of } => ins == GET_RESPONSE_INS && cla == of,
                Retrieval::Reissue(of) => header == of,
            };
            if fetch {
                let step = if matches!(held.by, Retrieval::GetResponse { .. }) && (p1, p2) != (0, 0)
                {
                    send_status(INCORRECT_P1_P2, tx)?
                } else {
                    self.serve(held, header, response, tx)?
                };
                self.header = header;
                self.phase = Phase::Header(0);
                return Ok(step);
            }
        }
        // Any other header gives up what is held. The application may still count the lost bytes as delivered.
        let dropped = self.dropped || self.held_len() > 0;
        if cla == 0xFF || matches!(ins >> 4, 0x6 | 0x9) {
            let sw = if cla == 0xFF {
                CLA_NOT_SUPPORTED
            } else {
                INS_NOT_SUPPORTED
            };
            let step = self.status(sw, tx)?;
            self.dropped = dropped;
            return Ok(step);
        }
        if ins == GET_RESPONSE_INS && dropped {
            let step = self.status(CONDITIONS_NOT_SATISFIED, tx)?;
            self.dropped = true;
            return Ok(step);
        }
        if ins == GET_RESPONSE_INS && command.len() < HEADER_LEN {
            return Err(CardError::CommandBufferTooSmall {
                needed: HEADER_LEN,
                available: command.len(),
            });
        }
        self.header = header;
        self.held = None;
        self.dropped = dropped;
        self.phase = Phase::Classify;
        if ins == GET_RESPONSE_INS {
            return self.transfer(Transfer::Outgoing, tx, command);
        }
        Ok(CardStep::Header([cla, ins, p1, p2, p3]))
    }

    /// Source: ISO/IEC 7816-3:2006 §10.3.3 (ACK `INS`: all the data bytes follow), §12.2.2 to §12.2.5 (the
    /// command APDU that each TPDU stands for).
    fn transfer(
        &mut self,
        transfer: Transfer,
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
        let p3 = usize::from(self.header[4]);
        let outgoing = transfer == Transfer::Outgoing;
        let with_le = transfer == Transfer::IncomingThenOutgoing && p3 > 0;
        let needed = match (outgoing, p3) {
            (true, _) => HEADER_LEN,
            (false, 0) => HEADER_LEN - 1,
            (false, n) => HEADER_LEN + n + usize::from(with_le),
        };
        if command.len() < needed {
            return Err(CardError::CommandBufferTooSmall {
                needed,
                available: command.len(),
            });
        }
        let len = if outgoing {
            HEADER_LEN
        } else {
            HEADER_LEN - usize::from(p3 == 0)
        };
        if outgoing || p3 == 0 {
            command[..len].copy_from_slice(&self.header[..len]);
            self.phase = Phase::Executing {
                outgoing,
                case_4: false,
            };
            self.dropped = false;
            return Ok(CardStep::Command { len });
        }
        room(tx, 1)?[0] = self.header[1];
        command[..len].copy_from_slice(&self.header[..len]);
        self.phase = Phase::Data { got: 0, with_le };
        Ok(CardStep::Send { len: 1 })
    }

    fn on_data(
        &mut self,
        got: usize,
        with_le: bool,
        byte: u8,
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
        let nc = usize::from(self.header[4]);
        let needed = HEADER_LEN + nc + usize::from(with_le);
        let available = command.len();
        let apdu = command
            .get_mut(..needed)
            .ok_or(CardError::CommandBufferTooSmall { needed, available })?;
        apdu[HEADER_LEN + got] = byte;
        if got + 1 < nc {
            self.phase = Phase::Data {
                got: got + 1,
                with_le,
            };
            return Ok(CardStep::Receive);
        }
        if with_le {
            apdu[HEADER_LEN + nc] = 0x00;
        }
        self.phase = Phase::Executing {
            outgoing: false,
            case_4: with_le,
        };
        self.dropped = false;
        Ok(CardStep::Command { len: needed })
    }

    /// Maps the application's response APDU. Source: ISO/IEC 7816-3:2006 §12.2.1, §12.2.3, §12.2.5;
    /// ISO/IEC 7816-4:2005 §5.1.3 (no data field with `SW1` `64` to `6F`).
    fn respond(
        &mut self,
        outgoing: bool,
        case_4: bool,
        response: &[u8],
        tx: &mut [u8],
    ) -> Result<CardStep, CardError> {
        let Some((data, &[sw1, sw2])) = response.split_last_chunk::<2>() else {
            return Err(CardError::ResponseTooShort(response.len()));
        };
        let sw = StatusWord::new(sw1, sw2);
        check_status(sw)?;
        let [cla, ins, p1, p2, p3] = self.header;
        if data.is_empty() || matches!(sw1, 0x64..=0x6F) {
            let step = self.status(sw, tx)?;
            if case_4 && sw == StatusWord::SUCCESS {
                // Case 4S.2: after `9000` the card is ready for a GET RESPONSE, data or none.
                self.held = Some(Held {
                    by: Retrieval::GetResponse { cla },
                    sent: 0,
                    total: 0,
                    sw,
                });
            }
            return Ok(step);
        }
        let held = Held {
            by: Retrieval::GetResponse { cla },
            sent: 0,
            total: data.len(),
            sw,
        };
        let step = if !outgoing {
            // Cases 4S.3 and 2E.2 d): the data waits for GET RESPONSE.
            let step = send_status(more(data.len()), tx)?;
            self.held = Some(held);
            step
        } else if data.len() < ne(p3) {
            // Case 2S.3: the data waits for the same command with P3 = Na.
            let sw = wrong_le(data.len());
            let held = Held {
                by: Retrieval::Reissue([cla, ins, p1, p2, sw.sw2()]),
                ..held
            };
            let step = send_status(sw, tx)?;
            self.held = Some(held);
            step
        } else {
            self.serve(held, self.header, response, tx)?
        };
        self.phase = Phase::Header(0);
        Ok(step)
    }

    /// Answers a header that fetches held data: `INS`, `P3` bytes of it and `61xx` or the final status; `6Cxx`
    /// when there are not that many; the status alone when there was no data at all.
    fn serve(
        &mut self,
        held: Held,
        header: [u8; HEADER_LEN],
        response: &[u8],
        tx: &mut [u8],
    ) -> Result<CardStep, CardError> {
        if held.total == 0 {
            let step = send_status(held.sw, tx)?;
            self.held = None;
            return Ok(step);
        }
        if response.len() != held.total + 2 {
            return Err(CardError::ResponseChanged);
        }
        let [_, ins, _, _, p3] = header;
        let n = ne(p3);
        let left = held.total - held.sent;
        if n > left {
            return send_status(wrong_le(left), tx);
        }
        let out = room(tx, n + 3)?;
        let sw = if left > n { more(left - n) } else { held.sw };
        out[0] = ins;
        out[1..=n].copy_from_slice(&response[held.sent..held.sent + n]);
        out[n + 1..].copy_from_slice(&[sw.sw1(), sw.sw2()]);
        // A reissue has `P3 = Na`, so only GET RESPONSE can leave a rest.
        self.held = (left > n).then_some(Held {
            sent: held.sent + n,
            ..held
        });
        Ok(CardStep::Send { len: n + 3 })
    }

    /// Ends the command with a status alone.
    fn status(&mut self, sw: StatusWord, tx: &mut [u8]) -> Result<CardStep, CardError> {
        check_status(sw)?;
        let step = send_status(sw, tx)?;
        self.held = None;
        self.phase = Phase::Header(0);
        Ok(step)
    }
}

/// Ne of a command that fetches data. Source: ISO/IEC 7816-3:2006 §10.3.2 (`P3 = 00` is 256).
fn ne(p3: u8) -> usize {
    if p3 == 0 { 256 } else { usize::from(p3) }
}

/// `61xx` for `left` bytes, `00` for 256 or more. Source: ISO/IEC 7816-3:2006 §12.2.5 case 4S.3, §12.2.6 d).
fn more(left: usize) -> StatusWord {
    let [.., low] = left.min(256).to_be_bytes();
    StatusWord::new(0x61, low)
}

/// `6Cxx` for `available` bytes, 1 to 255. Source: ISO/IEC 7816-3:2006 §12.2.3 case 2S.3.
fn wrong_le(available: usize) -> StatusWord {
    let [.., low] = available.to_be_bytes();
    StatusWord::new(0x6C, low)
}

/// Source: ISO/IEC 7816-3:2006 §10.3.3 (`SW1` is `6X` or `9X`, `60` is NULL).
fn check_status(sw: StatusWord) -> Result<(), CardError> {
    if matches!(sw.sw1(), 0x61..=0x6F | 0x90..=0x9F) {
        Ok(())
    } else {
        Err(CardError::InvalidStatus(sw))
    }
}

fn room(tx: &mut [u8], needed: usize) -> Result<&mut [u8], CardError> {
    let available = tx.len();
    tx.get_mut(..needed)
        .ok_or(CardError::TxBufferTooSmall { needed, available })
}

fn send_status(sw: StatusWord, tx: &mut [u8]) -> Result<CardStep, CardError> {
    room(tx, 2)?.copy_from_slice(&[sw.sw1(), sw.sw2()]);
    Ok(CardStep::Send { len: 2 })
}
