//! The interface-device side of T=0: a sans-IO state machine for one command TPDU (the five-byte header,
//! the procedure bytes of the card and the data bytes that follow them), and the mapping of a short command
//! APDU onto that header.
//!
//! It does no I/O and keeps no clock. The caller sends the bytes it is handed, reads one character when
//! told to, and reports what happened as an [`Event`]. It sits below [`Transmit`](crate::Transmit), like
//! [`t1`](crate::t1). This crate does not wire it to a reader; `ccid-usb` reaches it through
//! [`t0_driver`](crate::t0_driver).
//!
//! # What belongs to this engine and what does not
//!
//! * One *TPDU*: header, procedure bytes, data, `SW1 SW2` (ISO/IEC 7816-3:2006 §10.3). The engine
//!   returns the status bytes and any data; it does **not** act on them. `61xx` (GET RESPONSE) and `6Cxx`
//!   (resend with the exact Le), and the second TPDU of a case 4S command, are APDU-level and are in
//!   `apdu_core::get_response` and [`exchange`](crate::exchange) under [`Policy`](crate::Policy). Nothing
//!   of that is repeated here.
//! * Character-level matters are the driver's: the parity error signal and the repetition of a character
//!   (§7.3, "the receiver shall transmit an error signal ... the transmitter shall repeat the character"; §10.2
//!   makes it apply to T=0), the guard time and the 16 etu delay for `D = 64` (§10.2), the waiting time
//!   `WT = WI x 960 x Fi/f` (§10.2) and the end of the command 12 etu after `SW2` (§10.3.4). The engine never
//!   sees a character that failed its parity check, because the driver has had it repeated.
//!   [`Event::Timeout`] is the driver's report that `WT` ran out.
//!
//! # Not built
//!
//! * Extended-length commands (cases 2E, 3E, 4E of §12.2.6 to §12.2.8). [`Tpdu::from_command`] refuses them.
//! * The deprecated ACK values `INS xor 01` and `INS xor FE` (§10.3.3): they are answered with
//!   [`T0Error::InvalidProcedureByte`].
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §10 and §12.2.

use core::fmt;

use apdu_core::{Command, StatusWord};

/// The most data bytes one TPDU moves: `P3 = 00` in an outgoing transfer introduces 256 bytes.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.2 ("In an outgoing data transfer command, P3='00' introduces a 256-byte data
/// transfer from the card").
pub const MAX_OUTGOING: usize = 256;

/// The most data bytes an incoming transfer carries: `P3` is one byte and `P3 = 00` introduces none.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.2 ("In an incoming data transfer command, P3='00' introduces no data
/// transfer"), §12.2.4 (case 3S, Nc from 1 to 255).
pub const MAX_INCOMING: usize = 255;

/// The length of the command header: CLA, INS, P1, P2, P3.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.2.
pub const HEADER_LEN: usize = 5;

/// The procedure byte that asks for no action.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.3 and Table 11 (NULL, `60`).
pub const NULL_BYTE: u8 = 0x60;

/// The direction of the data transfer of a command, known a priori to both sides.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.1 ("commands for incoming data transfer where the data bytes enter the card
/// ... and commands for outgoing data transfer where the data bytes leave the card").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The data bytes go from the interface device to the card (cases 1, 3 and 4). Case 1 is the incoming
    /// transfer with no data bytes.
    Incoming,
    /// The data bytes go from the card to the interface device (case 2).
    Outgoing,
}

/// A command TPDU: the header and, for an incoming transfer, the data bytes.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.2 (header), §12.2.2 to §12.2.5 (the mapping of cases 1, 2S, 3S, 4S).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpdu<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    p3: u8,
    direction: Direction,
    data: &'a [u8],
    ne: Option<u32>,
}

impl<'a> Tpdu<'a> {
    /// An incoming-transfer TPDU: `data` goes to the card and `P3` is its length; no data is case 1 (`P3 = 00`).
    ///
    /// # Errors
    ///
    /// [`T0Error::InvalidCla`] for `FF`, [`T0Error::InvalidIns`] for `6X` and `9X`, [`T0Error::DataTooLong`]
    /// above 255 bytes.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.3.2 (CLA `FF` and INS `6X`, `9X` invalid; "P3 encodes the number of data
    /// bytes"; `P3 = 00` introduces no data in an incoming transfer), §12.2.2 and §12.2.4.
    pub fn incoming(cla: u8, ins: u8, p1: u8, p2: u8, data: &'a [u8]) -> Result<Self, T0Error> {
        check_header(cla, ins)?;
        if data.len() > MAX_INCOMING {
            return Err(T0Error::DataTooLong(data.len()));
        }
        Ok(Self {
            cla,
            ins,
            p1,
            p2,
            p3: u8::try_from(data.len()).map_err(|_| T0Error::DataTooLong(data.len()))?,
            direction: Direction::Incoming,
            data,
            ne: None,
        })
    }

    /// An outgoing-transfer TPDU asking for `ne` bytes, 1 to 256; `P3 = 00` when `ne` is 256.
    ///
    /// # Errors
    ///
    /// [`T0Error::InvalidNe`] outside 1 to 256, and the header errors of [`incoming`](Self::incoming).
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.3.2 (`P3 = 00` in an outgoing transfer introduces 256 bytes), §12.2.3
    /// ("'00' means the maximum, 256").
    pub fn outgoing(cla: u8, ins: u8, p1: u8, p2: u8, ne: u32) -> Result<Self, T0Error> {
        check_header(cla, ins)?;
        if ne == 0 || ne > 256 {
            return Err(T0Error::InvalidNe(ne));
        }
        Ok(Self {
            cla,
            ins,
            p1,
            p2,
            // 256 wraps to 0x00 on purpose
            p3: u8::try_from(ne & 0xFF).map_err(|_| T0Error::InvalidNe(ne))?,
            direction: Direction::Outgoing,
            data: &[],
            ne: Some(ne),
        })
    }

    /// Maps a short command APDU onto its command TPDU.
    ///
    /// * Case 1 (no data, no Le): `P3 = 00`, incoming (§12.2.2).
    /// * Case 2S (Le only): `P3` is the Le byte, so Ne 256 is `00`; outgoing (§12.2.3).
    /// * Case 3S (data only): `P3 = Nc`; incoming (§12.2.4).
    /// * Case 4S (data and Le): the Le field is cut off, `P3 = Nc`, incoming (§12.2.5). [`ne`](Self::ne)
    ///   keeps the Le the caller needs for the GET RESPONSE that follows (cases 4S.2 and 4S.3); building that
    ///   command is `apdu_core::get_response`, and when to send it is [`exchange`](crate::exchange).
    ///
    /// # Errors
    ///
    /// [`T0Error::Extended`] for data above 255 bytes or an Le above 256 (cases 2E, 3E, 4E are not built),
    /// [`T0Error::InvalidNe`] for an Le of 0, and the header errors of [`incoming`](Self::incoming).
    ///
    /// Source: ISO/IEC 7816-3:2006 §12.2.2 to §12.2.5.
    pub fn from_command(command: &Command<'a>) -> Result<Self, T0Error> {
        if command.data.len() > MAX_INCOMING {
            return Err(T0Error::Extended);
        }
        match (command.data.is_empty(), command.le) {
            (_, Some(le)) if le == 0 => Err(T0Error::InvalidNe(le)),
            (_, Some(le)) if le > 256 => Err(T0Error::Extended),
            (true, None) => Self::incoming(command.cla, command.ins, command.p1, command.p2, &[]),
            (true, Some(le)) => {
                Self::outgoing(command.cla, command.ins, command.p1, command.p2, le)
            }
            (false, None) => Self::incoming(
                command.cla,
                command.ins,
                command.p1,
                command.p2,
                command.data,
            ),
            (false, Some(le)) => {
                let mut t = Self::incoming(
                    command.cla,
                    command.ins,
                    command.p1,
                    command.p2,
                    command.data,
                )?;
                t.ne = Some(le);
                Ok(t)
            }
        }
    }

    /// The five header bytes, in the order they are sent.
    #[must_use]
    pub const fn header(&self) -> [u8; HEADER_LEN] {
        [self.cla, self.ins, self.p1, self.p2, self.p3]
    }

    /// The direction of the data transfer.
    #[must_use]
    pub const fn direction(&self) -> Direction {
        self.direction
    }

    /// `P3`.
    #[must_use]
    pub const fn p3(&self) -> u8 {
        self.p3
    }

    /// The Le of the command APDU: for an outgoing TPDU the data it asks for, for a case 4S command the
    /// data to fetch afterwards with GET RESPONSE; `None` for cases 1 and 3.
    #[must_use]
    pub const fn ne(&self) -> Option<u32> {
        self.ne
    }

    /// The number of data bytes the card is to send: `P3`, or 256 for `P3 = 00`; 0 for an incoming transfer.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.3.2.
    #[must_use]
    pub const fn outgoing_len(&self) -> usize {
        match self.direction {
            Direction::Incoming => 0,
            Direction::Outgoing => {
                if self.p3 == 0 {
                    MAX_OUTGOING
                } else {
                    self.p3 as usize
                }
            }
        }
    }
}

fn check_header(cla: u8, ins: u8) -> Result<(), T0Error> {
    if cla == 0xFF {
        return Err(T0Error::InvalidCla);
    }
    if matches!(ins >> 4, 0x6 | 0x9) {
        return Err(T0Error::InvalidIns(ins));
    }
    Ok(())
}

/// How a procedure byte is read.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.3 and Table 11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Procedure {
    /// `60`: no action, wait for another procedure byte.
    Null,
    /// `6X` or `9X` except `60`: the first status byte; `SW2` follows.
    Sw1(u8),
    /// The value of INS: all remaining data bytes are transferred.
    AckAll,
    /// INS exclusive-or `FF`: only the next data byte is transferred.
    AckOne,
}

/// Classifies a procedure byte for a command with this `ins`, or `None` for any other value (invalid).
///
/// `60` is tested first, then `6X` and `9X`; INS itself can be neither (§10.3.2), so the classes cannot collide,
/// and neither can `INS xor FF`, which would have to be `6X` or `9X` for an INS that is not allowed.
///
/// Source: ISO/IEC 7816-3:2006 §10.3.3 ("Any other value is invalid").
#[must_use]
pub const fn classify(ins: u8, byte: u8) -> Option<Procedure> {
    if byte == NULL_BYTE {
        Some(Procedure::Null)
    } else if byte >> 4 == 0x6 || byte >> 4 == 0x9 {
        Some(Procedure::Sw1(byte))
    } else if byte == ins {
        Some(Procedure::AckAll)
    } else if byte == ins ^ 0xFF {
        Some(Procedure::AckOne)
    } else {
        None
    }
}

/// What happened, reported by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Begin a command: the TPDU is the `tpdu` argument of [`T0Engine::step`].
    Start,
    /// One character arrived, after any repetition the parity rules of §7.3 needed.
    Character(u8),
    /// `WT` ran out while waiting for a character. Source: ISO/IEC 7816-3:2006 §10.3.3 ("show its disapproval
    /// by becoming unresponsive (WT will be exceeded)").
    Timeout,
}

/// What the caller does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send `tx[..len]`, then read one character.
    Send {
        /// Bytes in the `tx` buffer.
        len: usize,
    },
    /// Read one character.
    Receive,
    /// The TPDU is complete: the response data is `out[..data_len]` and the status bytes are `sw`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §10.3.4.
    Done {
        /// Data bytes in the `out` buffer.
        data_len: usize,
        /// `SW1 SW2`.
        sw: StatusWord,
    },
}

/// Why an event was refused or a command ended without a status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T0Error {
    /// CLA `FF` is invalid. Source: ISO/IEC 7816-3:2006 §10.3.2.
    InvalidCla,
    /// INS `6X` and `9X` are invalid. Source: ISO/IEC 7816-3:2006 §10.3.2.
    InvalidIns(u8),
    /// An incoming transfer of more than 255 bytes.
    DataTooLong(usize),
    /// An Le outside 1 to 256.
    InvalidNe(u32),
    /// An extended-length command; not built.
    Extended,
    /// A start event while a command is running.
    Busy,
    /// A character or a time-out with no command running.
    NoTransaction,
    /// `tx` is too small for the header or the data to send.
    TxBufferTooSmall {
        /// Bytes needed.
        needed: usize,
        /// Bytes `tx` has.
        available: usize,
    },
    /// `out` is too small for the data the command can return.
    ResponseBufferTooSmall {
        /// Bytes needed.
        needed: usize,
        /// Bytes `out` has.
        available: usize,
    },
    /// The `tpdu` of a later call is not the one that was started.
    CommandChanged,
    /// The card sent a procedure byte that is none of NULL, `SW1`, ACK. Source: ISO/IEC 7816-3:2006 §10.3.3.
    InvalidProcedureByte(u8),
    /// `WT` ran out: the card is unresponsive, which is how it shows disapproval. The command is over; what
    /// to do next (reset, deactivate) is the caller's. Source: ISO/IEC 7816-3:2006 §10.3.3.
    Unresponsive,
}

impl fmt::Display for T0Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidCla => f.write_str("CLA FF is invalid"),
            Self::InvalidIns(v) => write!(f, "INS {v:02X} (6X, 9X) is invalid"),
            Self::DataTooLong(n) => write!(f, "{n} data bytes do not fit one incoming TPDU"),
            Self::InvalidNe(n) => write!(f, "Le {n} is outside 1..=256"),
            Self::Extended => f.write_str("extended-length commands are not built"),
            Self::Busy => f.write_str("a command is already running"),
            Self::NoTransaction => f.write_str("no command is running"),
            Self::TxBufferTooSmall { needed, available } => {
                write!(f, "{needed} bytes to send do not fit {available}")
            }
            Self::ResponseBufferTooSmall { needed, available } => {
                write!(f, "response of {needed} bytes does not fit {available}")
            }
            Self::CommandChanged => f.write_str("the TPDU is not the one that was started"),
            Self::InvalidProcedureByte(b) => write!(f, "invalid procedure byte {b:02X}"),
            Self::Unresponsive => f.write_str("the card did not answer within WT"),
        }
    }
}

impl core::error::Error for T0Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// The next character is a procedure byte.
    Procedure,
    /// This many data bytes are still to come from the card, then a procedure byte follows.
    Data(usize),
    /// `SW1` was read; `SW2` is next.
    Sw2(u8),
}

/// The interface-device side of T=0 for one command TPDU at a time. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct T0Engine {
    phase: Phase,
    /// Incoming data bytes sent so far.
    sent: usize,
    /// Outgoing data bytes received so far.
    received: usize,
}

impl Default for T0Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl T0Engine {
    /// A new, idle engine. T=0 keeps no sequence state between commands.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            sent: 0,
            received: 0,
        }
    }

    /// Advances the machine by one event.
    ///
    /// `tpdu` must be the same on every call of one command. `tx` receives the bytes to send (260 bytes
    /// always suffice). `out` receives the data bytes the card sends and must hold [`Tpdu::outgoing_len`].
    ///
    /// # Errors
    ///
    /// A [`T0Error`]. Every error except [`T0Error::Busy`] and [`T0Error::NoTransaction`] ends the command.
    pub fn step(
        &mut self,
        tpdu: &Tpdu<'_>,
        event: Event,
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, T0Error> {
        let result = self.dispatch(tpdu, event, tx, out);
        if let Err(e) = result {
            if !matches!(e, T0Error::Busy | T0Error::NoTransaction) {
                self.phase = Phase::Idle;
            }
        }
        result
    }

    fn dispatch(
        &mut self,
        tpdu: &Tpdu<'_>,
        event: Event,
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, T0Error> {
        match event {
            Event::Start => {
                if self.phase != Phase::Idle {
                    return Err(T0Error::Busy);
                }
                let needed = tpdu.outgoing_len();
                if out.len() < needed {
                    return Err(T0Error::ResponseBufferTooSmall {
                        needed,
                        available: out.len(),
                    });
                }
                let header = tpdu.header();
                let available = tx.len();
                tx.get_mut(..HEADER_LEN)
                    .ok_or(T0Error::TxBufferTooSmall {
                        needed: HEADER_LEN,
                        available,
                    })?
                    .copy_from_slice(&header);
                self.sent = 0;
                self.received = 0;
                self.phase = Phase::Procedure;
                Ok(Step::Send { len: HEADER_LEN })
            }
            Event::Timeout => {
                if self.phase == Phase::Idle {
                    return Err(T0Error::NoTransaction);
                }
                Err(T0Error::Unresponsive)
            }
            Event::Character(byte) => match self.phase {
                Phase::Idle => Err(T0Error::NoTransaction),
                Phase::Procedure => self.procedure(tpdu, byte, tx),
                Phase::Data(left) => {
                    let available = out.len();
                    *out.get_mut(self.received)
                        .ok_or(T0Error::ResponseBufferTooSmall {
                            needed: self.received + 1,
                            available,
                        })? = byte;
                    self.received += 1;
                    self.phase = if left > 1 {
                        Phase::Data(left - 1)
                    } else {
                        Phase::Procedure
                    };
                    Ok(Step::Receive)
                }
                Phase::Sw2(sw1) => {
                    self.phase = Phase::Idle;
                    Ok(Step::Done {
                        data_len: self.received,
                        sw: StatusWord::new(sw1, byte),
                    })
                }
            },
        }
    }

    /// Source: ISO/IEC 7816-3:2006 §10.3.3 and Table 11.
    fn procedure(&mut self, tpdu: &Tpdu<'_>, byte: u8, tx: &mut [u8]) -> Result<Step, T0Error> {
        let Some(kind) = classify(tpdu.ins, byte) else {
            return Err(T0Error::InvalidProcedureByte(byte));
        };
        match (kind, tpdu.direction) {
            (Procedure::Null, _) => Ok(Step::Receive),
            (Procedure::Sw1(sw1), _) => {
                self.phase = Phase::Sw2(sw1);
                Ok(Step::Receive)
            }
            (Procedure::AckAll, Direction::Incoming) => self.send_data(tpdu, usize::MAX, tx),
            (Procedure::AckOne, Direction::Incoming) => self.send_data(tpdu, 1, tx),
            (Procedure::AckAll, Direction::Outgoing) => {
                Ok(self.expect_data(tpdu.outgoing_len().saturating_sub(self.received)))
            }
            (Procedure::AckOne, Direction::Outgoing) => {
                Ok(self.expect_data(tpdu.outgoing_len().saturating_sub(self.received).min(1)))
            }
        }
    }

    /// Sends up to `limit` of the data bytes not yet sent; with none left, waits for the next procedure byte.
    fn send_data(&mut self, tpdu: &Tpdu<'_>, limit: usize, tx: &mut [u8]) -> Result<Step, T0Error> {
        let rest = tpdu.data.get(self.sent..).ok_or(T0Error::CommandChanged)?;
        let n = rest.len().min(limit);
        if n == 0 {
            return Ok(Step::Receive);
        }
        let available = tx.len();
        tx.get_mut(..n)
            .ok_or(T0Error::TxBufferTooSmall {
                needed: n,
                available,
            })?
            .copy_from_slice(&rest[..n]);
        self.sent += n;
        Ok(Step::Send { len: n })
    }

    fn expect_data(&mut self, count: usize) -> Step {
        if count > 0 {
            self.phase = Phase::Data(count);
        }
        Step::Receive
    }
}
