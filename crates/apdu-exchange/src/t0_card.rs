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
//! # ENVELOPE
//!
//! A command with an extended length field and more than 255 data bytes reaches a T=0 card cut into the data
//! fields of ENVELOPE command TPDUs, INS `C2` (§12.2.7 case 3E.2, §12.2.8 case 4E.2), which is what
//! [`T0Driver`](crate::t0_driver::T0Driver) sends. The card collects the string itself in the `command` buffer:
//! it acknowledges each TPDU without asking the application, answers `9000` while the string is not whole, and
//! hands over the command APDU the string holds, in its extended form. The application never sees the ENVELOPE.
//! ENVELOPE INS `C3` (a BER-TLV data object, ISO/IEC 7816-4:2005 §7.6.2) is not collected and reaches the
//! application like any other command.
//!
//! **Where the string ends.** §12.2.7 says that "the absence of data bytes means end of data string" without
//! saying whether that is a command to send, and `T0Driver` sends none. So the card goes by the extended Lc at
//! the start of the string (§12.1.3): it is whole at `7 + Nc` bytes (case 3E, or a case 4E command cut off
//! before its Le, as `T0Driver` sends it) or at `9 + Nc` (the two byte Le is in the string, as
//! [`exchange`](crate::exchange) sends it under `Oversize::Envelope`). A host that puts the Le in the string must
//! not end a segment at `7 + Nc`, where the two cannot be told apart; `exchange` never does. A string that has the Le is handed over
//! as it is. One that has none does not say whether a response is expected, so the card stops with
//! [`CardStep::Header`] (`CLA INS P1 P2` of the command in the string, then `00`): [`Transfer::Incoming`] hands
//! over the `7 + Nc` bytes, the other two append the Le `0000` (Ne 65 536) as case 4S gets `00`, and
//! [`CardEvent::Refuse`] ends it.
//!
//! **What is answered otherwise.** An ENVELOPE that breaks the string off ends it: nothing of it is handed over.
//!
//! An empty ENVELOPE that follows a whole string, with its CLA and P1 P2 `0000` and no other header between, ends
//! nothing: it is answered with the status the command's last segment got, and what is held stays.
//!
//! **A string has no start marker.** A host that begins a string again after a failed exchange, while the card
//! still holds part of the first, is appended to it, and the command that results is not the one sent: the card
//! cannot tell. Reset the card ([`T0Card::reset`]) after a failed exchange. Where the card is known to wait for a
//! header, an empty ENVELOPE, or any other command, ends the string too.
//!
//! | The ENVELOPE TPDU | Status |
//! |---|---|
//! | P1 P2 not `0000` | `6A86` |
//! | a CLA other than the string's | `6985` |
//! | `P3 = 00` (end of data before the APDU is whole) | `6700` |
//! | the string's 5th byte is not `00`, its Lc is `0000`, or it runs past `9 + Nc` | `6700` |
//! | `command` cannot hold the segment, or `9 + Nc` bytes | `6700` |
//!
//! Any other header also ends the string and is a new command. After a string broken off by it or by one of the
//! above, a GET RESPONSE gets `6985`, as after dropped response data (below).
//!
//! The response goes out as that of a case 3 or case 4 command: the CLA for GET RESPONSE is the ENVELOPE's.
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
//! * An extended Le without command data beyond 256 (case 2E, §12.2.6), and an ENVELOPE string holding a
//!   short or a case 2E command: no host of this crate sends one. A string that stops short of what its Lc asks
//!   for, or before an Lc, is answered `9000` and never runs: a case 1 command (4 bytes), a case 2S one with Le
//!   `00` and a case 2E one among them. One with another 5th byte gets `6700`.
//! * A string with its Le from a host that cuts it exactly before the Le: it is whole without it.
//! * The command chaining bit on the ENVELOPE TPDUs of the last command of a chain (§12.2.1, second rule): a CLA
//!   that changes within a string is refused.
//! * The one-byte ACK `INS xor FF` (§10.3.3): the card always acknowledges all the data with `INS`.
//! * Character-level duties (parity error signal and repetition, §7.3; guard time; the card's waiting time,
//!   §10.2): the caller's. [`CardEvent::Null`] sends the NULL byte that asks for more time.
//! * PPS: a first byte `FF` is read as the invalid CLA it is under T=0.
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §10.3, §12.1.3 and §12.2.

use core::fmt;

use apdu_core::{ENVELOPE_INS_APDU, GET_RESPONSE_INS, StatusWord};

use crate::t0::{HEADER_LEN, NULL_BYTE};

/// The longest thing the card sends at once: the ACK, 256 data bytes, `SW1 SW2`.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.2, §10.3.3.
pub const TX_LEN: usize = 259;

/// The longest command APDU with short length fields: header, Lc, 255 data bytes, Le. A command that comes by
/// ENVELOPE is longer: `command` must hold `9 + Nc` bytes to take one (header, three byte Lc, data, two byte Le).
///
/// Source: ISO/IEC 7816-3:2006 §12.1.3 (cases 4S and 4E).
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
/// `69 85`: the answer to GET RESPONSE after held bytes were dropped or an ENVELOPE string was broken off, and to
/// an ENVELOPE of another CLA than the string's.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 6 (conditions of use not satisfied). Its use here is this crate's.
const CONDITIONS_NOT_SATISFIED: StatusWord = StatusWord(0x6985);
/// `67 00`: the answer to an ENVELOPE whose string is not a command APDU the card can take.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3, Table 6 (wrong length). Its use here is this crate's.
const WRONG_LENGTH: StatusWord = StatusWord(0x6700);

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
    /// A command header arrived: answer [`CardEvent::Transfer`] or [`CardEvent::Refuse`]. After an ENVELOPE
    /// string without an Le field it is the header of the command in the string, and the fifth byte is `00`
    /// and stands for nothing. See the [module documentation](self).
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
    /// `command` cannot hold the command APDU ([`MAX_COMMAND_LEN`] always does for one with short fields). An
    /// ENVELOPE that does not fit gets `6700` instead, unless `command` has shrunk during the string.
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
    /// The ACK of an ENVELOPE is out: `got` of its `P3` bytes are in the command buffer.
    Segment { got: usize },
    /// The ENVELOPE string is whole, `len` bytes without an Le: the caller is to say how it moves its data.
    ClassifyString { len: usize },
}

/// The ENVELOPE string being collected at the start of the command buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Envelope {
    cla: u8,
    /// Bytes of the whole segments so far.
    len: usize,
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
    /// Held bytes were dropped unfetched, or a string broken off, and the application has had no command since.
    dropped: bool,
    envelope: Option<Envelope>,
    /// The CLA of the string whose command was answered last and the status sent for it, until another header.
    ended: Option<(u8, StatusWord)>,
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
            envelope: None,
            ended: None,
        }
    }

    /// Returns to the state after a card reset: any command, any ENVELOPE string and any held data
    /// are dropped. It also forgets that response data was dropped, so the application has to be reset with the card:
    /// one that still counts bytes as delivered would answer the next GET RESPONSE from past them.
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
    /// `command` the command APDU ([`MAX_COMMAND_LEN`], or `9 + Nc` for a command of `Nc` data bytes that comes
    /// by ENVELOPE); `command` must be the same buffer, left alone, for the whole of a command and of an
    /// ENVELOPE string, which spans several TPDUs.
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
                Phase::Segment { got } => self.on_segment(got, byte, tx, command),
                Phase::Classify | Phase::ClassifyString { .. } | Phase::Executing { .. } => {
                    Err(CardError::UnexpectedCharacter(byte))
                }
            },
            CardEvent::Transfer(transfer) => match self.phase {
                Phase::Classify => self.transfer(transfer, tx, command),
                Phase::ClassifyString { len } => self.transfer_string(len, transfer, command),
                _ => Err(CardError::NoHeader),
            },
            CardEvent::Refuse(sw) => {
                if !matches!(self.phase, Phase::Classify | Phase::ClassifyString { .. }) {
                    return Err(CardError::NoHeader);
                }
                let step = self.status(sw, tx)?;
                self.note_string_answered(sw);
                Ok(step)
            }
            CardEvent::Respond => {
                let Phase::Executing { outgoing, case_4 } = self.phase else {
                    return Err(CardError::NoCommand);
                };
                let step = self.respond(outgoing, case_4, response, tx)?;
                // A command from a string is answered with a status alone.
                if let [sw1, sw2, ..] = *tx {
                    self.note_string_answered(StatusWord::new(sw1, sw2));
                }
                Ok(step)
            }
            CardEvent::Null => {
                if !matches!(
                    self.phase,
                    Phase::Classify | Phase::ClassifyString { .. } | Phase::Executing { .. }
                ) {
                    return Err(CardError::NoCommand);
                }
                room(tx, 1)?[0] = NULL_BYTE;
                Ok(CardStep::Send { len: 1 })
            }
        }
    }

    /// After the status of a command: if it came by ENVELOPE, remembers it for the empty ENVELOPE that may say
    /// the data string has ended (ISO/IEC 7816-3:2006 §12.2.7).
    fn note_string_answered(&mut self, sw: StatusWord) {
        let [cla, ins, ..] = self.header;
        if ins == ENVELOPE_INS_APDU {
            self.ended = Some((cla, sw));
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §10.3.2 (the header; CLA `FF`, INS `6X` and `9X` invalid), §12.2.5 (GET
    /// RESPONSE), §12.2.7 (ENVELOPE).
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
        // "The absence of data bytes means end of data string" (§12.2.7), after a string that is already whole
        // and answered: the same status again, and nothing else changes.
        if let Some((of, sw)) = self.ended {
            if header == [of, ENVELOPE_INS_APDU, 0, 0, 0] {
                let step = send_status(sw, tx)?;
                self.header = header;
                self.phase = Phase::Header(0);
                return Ok(step);
            }
        }
        let step = self.on_new_header(header, response, tx, command)?;
        self.ended = None;
        Ok(step)
    }

    /// Any header but the empty ENVELOPE after a whole string.
    fn on_new_header(
        &mut self,
        header: [u8; HEADER_LEN],
        response: &[u8],
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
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
        // Any other header gives up what is held, and all but the next segment of an ENVELOPE string. The
        // application may still count the lost bytes as delivered.
        let broken = self
            .envelope
            .is_some_and(|e| (ins, cla, p1, p2) != (ENVELOPE_INS_APDU, e.cla, 0, 0));
        let dropped = self.dropped || self.held_len() > 0 || broken;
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
        if ins == ENVELOPE_INS_APDU {
            return self.on_envelope(header, dropped, tx, command.len());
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
        self.envelope = None;
        self.phase = Phase::Classify;
        if ins == GET_RESPONSE_INS {
            return self.transfer(Transfer::Outgoing, tx, command);
        }
        Ok(CardStep::Header([cla, ins, p1, p2, p3]))
    }

    /// The header of an ENVELOPE TPDU: the ACK, or a status that ends the string. Source: ISO/IEC 7816-3:2006
    /// §12.2.7, §10.3.3 (a status in place of the ACK); ISO/IEC 7816-4:2005 §7.6.2 (P1 P2 `0000`).
    fn on_envelope(
        &mut self,
        header: [u8; HEADER_LEN],
        dropped: bool,
        tx: &mut [u8],
        available: usize,
    ) -> Result<CardStep, CardError> {
        let [cla, ins, p1, p2, p3] = header;
        let so_far = self.envelope.map_or(0, |e| e.len);
        let refused = if (p1, p2) != (0, 0) {
            Some(INCORRECT_P1_P2)
        } else if self.envelope.is_some_and(|e| e.cla != cla) {
            Some(CONDITIONS_NOT_SATISFIED)
        } else if p3 == 0 || so_far + usize::from(p3) > available {
            Some(WRONG_LENGTH)
        } else {
            None
        };
        if let Some(sw) = refused {
            let begun = self.envelope.is_some();
            let step = self.status(sw, tx)?;
            self.dropped = dropped || begun;
            return Ok(step);
        }
        room(tx, 1)?[0] = ins;
        self.header = header;
        self.held = None;
        self.dropped = dropped;
        self.envelope = Some(Envelope { cla, len: so_far });
        self.phase = Phase::Segment { got: 0 };
        Ok(CardStep::Send { len: 1 })
    }

    /// A data byte of an ENVELOPE; after the last one of its TPDU the string is judged. Source: ISO/IEC
    /// 7816-3:2006 §12.2.7, §12.2.8, §12.1.3 (the extended Lc and Le).
    fn on_segment(
        &mut self,
        got: usize,
        byte: u8,
        tx: &mut [u8],
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
        // `on_envelope` set it before the phase.
        let Some(Envelope { cla, len }) = self.envelope else {
            return Err(CardError::UnexpectedCharacter(byte));
        };
        let total = len + usize::from(self.header[4]);
        let available = command.len();
        let string = command
            .get_mut(..total)
            .ok_or(CardError::CommandBufferTooSmall {
                needed: total,
                available,
            })?;
        string[len + got] = byte;
        if len + got + 1 < total {
            self.phase = Phase::Segment { got: got + 1 };
            return Ok(CardStep::Receive);
        }
        match judge(string, available) {
            Judged::Wrong => {
                let step = self.status(WRONG_LENGTH, tx)?;
                self.dropped = true;
                Ok(step)
            }
            Judged::More => {
                let step = send_status(StatusWord::SUCCESS, tx)?;
                self.envelope = Some(Envelope { cla, len: total });
                self.phase = Phase::Header(0);
                Ok(step)
            }
            Judged::Whole { with_le: true } => Ok(self.hand_over(total, true)),
            Judged::Whole { with_le: false } => {
                let header = [string[0], string[1], string[2], string[3], 0];
                self.envelope = None;
                self.phase = Phase::ClassifyString { len: total };
                Ok(CardStep::Header(header))
            }
        }
    }

    /// The caller's answer for a string without an Le. Source: ISO/IEC 7816-3:2006 §12.2.8 (case 4E.2: the Le is
    /// cut off), §12.1.3 (`0000` is Ne 65 536).
    fn transfer_string(
        &mut self,
        len: usize,
        transfer: Transfer,
        command: &mut [u8],
    ) -> Result<CardStep, CardError> {
        let case_4 = transfer != Transfer::Incoming;
        let needed = if case_4 { len + 2 } else { len };
        let available = command.len();
        let apdu = command
            .get_mut(..needed)
            .ok_or(CardError::CommandBufferTooSmall { needed, available })?;
        apdu[len..].fill(0x00);
        Ok(self.hand_over(needed, case_4))
    }

    /// The command from an ENVELOPE string goes to the caller.
    fn hand_over(&mut self, len: usize, case_4: bool) -> CardStep {
        self.envelope = None;
        self.dropped = false;
        self.phase = Phase::Executing {
            outgoing: false,
            case_4,
        };
        CardStep::Command { len }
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
        self.envelope = None;
        self.phase = Phase::Header(0);
        Ok(step)
    }
}

/// What an ENVELOPE string is after a segment.
enum Judged {
    /// Not whole.
    More,
    /// A whole command APDU, with or without its Le.
    Whole { with_le: bool },
    /// No command APDU the card can take.
    Wrong,
}

/// Judges a string by its extended Lc; `available` is the command buffer, which must hold `9 + Nc`. Source:
/// ISO/IEC 7816-3:2006 §12.1.3 (cases 3E and 4E: `00`, two bytes Lc, the data, and in 4E two bytes Le).
fn judge(string: &[u8], available: usize) -> Judged {
    match *string {
        [_, _, _, _, zero, ..] if zero != 0 => Judged::Wrong,
        [_, _, _, _, _, high, low, ..] => {
            let nc = usize::from(u16::from_be_bytes([high, low]));
            if nc == 0 || nc + 9 > available || string.len() > nc + 9 {
                Judged::Wrong
            } else if string.len() == nc + 7 {
                Judged::Whole { with_le: false }
            } else if string.len() == nc + 9 {
                Judged::Whole { with_le: true }
            } else {
                Judged::More
            }
        }
        _ => Judged::More,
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
