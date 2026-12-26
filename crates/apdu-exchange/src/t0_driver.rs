//! The APDU level of T=0, interface-device side: one command APDU carried by as many command TPDUs as
//! ISO/IEC 7816-3:2006 §12.2 needs, sans-IO like [`T0Engine`] which it drives.
//!
//! The caller feeds the same [`Event`]s as for the engine (`Start`, `Character`, `Timeout`) and gets the
//! same [`Step`]s back: send these bytes, read one character, or the APDU is complete. The driver starts the
//! next TPDU itself when one ends, so the caller never sees the seam: the bytes of a case 4S command, its
//! GET RESPONSE and the data of both come through one run of `step` calls.
//!
//! # What is mapped
//!
//! | Command APDU | TPDUs | Source |
//! |---|---|---|
//! | case 1 | the header, `P3 = 00` | §12.2.2 |
//! | case 2S, 2E.1 (Ne up to 256) | the header, `P3 = Ne` (`00` for 256); `6Cxx` resends with `P3 = SW2` and keeps the first Ne bytes | §12.2.3, §12.2.6 |
//! | case 2E.2 (Ne above 256) | the header with `P3 = 00`; then GET RESPONSE while `61xx` | §12.2.6 |
//! | case 3S, 3E.1 (Nc up to 255) | the header with `P3 = Nc`, the data | §12.2.4, §12.2.7 |
//! | case 4S, 4E.1 | the header with `P3 = Nc` and the data (Le cut off), then GET RESPONSE after `9000` or `61xx` | §12.2.5, §12.2.8 |
//! | case 3E.2, 4E.2 (Nc above 255) | ENVELOPE TPDUs (INS `C2`) of up to 255 bytes, then as case 3E.1 or 4E.1 from the last one's status | §12.2.7, §12.2.8 |
//!
//! GET RESPONSE, the `6Cxx` re-issue and the ENVELOPE commands are built by `apdu_core` (`get_response`,
//! `get_response_for`, `reissue_with_exact_le`, `EnvelopeSplitter`); this module decides when to send them.
//!
//! # The two tensions the standards leave
//!
//! * **The Le of GET RESPONSE after `61xx`.** ISO/IEC 7816-3:2006 §12.2.5 (4S.3) and §12.2.6 d) send `P3 =
//!   min(Nx, Ne less what was received)` and stop at Ne; ISO/IEC 7816-4:2005 §5.1.3 and SP 800-73-5 Part 2 §4.2.6
//!   send `Le = SW2` and keep going while `61xx`. Both are in a standard, so [`GetResponseLe`] chooses, and the
//!   default is the second, which is what [`exchange`](crate::exchange) does. Neither is declared the right one.
//! * **The chaining bit.** The driver never edits CLA: every command TPDU and every ENVELOPE carries the CLA of
//!   the command APDU, and GET RESPONSE carries it or the fixed class of [`Policy::get_response_cla`]. For a
//!   command in a chain (`0xx1 xxxx`) that is the first rule of §12.2.1. The second rule (the TPDUs of the *last*
//!   command of a chain are marked `0xx1 xxxx` except the last, "if the card supports command chaining") is not
//!   built: the driver does not know a card's chaining capability, and which GET RESPONSE is the last is known only
//!   after its status arrives. Nor does the driver touch the question of what chaining does to a non-interindustry
//!   class byte; that is the exchange layer's.
//!
//! # What is not here
//!
//! * Character-level duties (parity error signal, repetition, guard time, `WT`) are the caller's, as for the engine.
//! * Splitting a command into a *chain* of APDUs (`Policy::oversize`, `Policy::chain_chunk_len`) is the exchange
//!   layer's: this driver carries one APDU. A command with more than 255 data bytes goes by ENVELOPE, the only
//!   mapping §12.2.7 and §12.2.8 give, unless [`Policy::chaining`] is [`Chaining::Never`].
//! * It does not implement [`Transmit`](crate::Transmit) or talk to a reader: `ccid-usb`'s `T0Reader` does both.
//!
//! Source for every rule: ISO/IEC 7816-3:2006 §12.2, read through the `primarysource` ISO collection and in
//! `pdftotext -raw` output of the PDF. Table 14 comes out of the extraction with its rows interleaved; the rows
//! below that rest on it alone are marked unread in the roadmap.

use core::fmt;

use apdu_core::{
    Class, Command, EnvelopeKind, EnvelopeSplitter, Form, SHORT_MAX_LC, SHORT_MAX_LE, StatusWord,
    get_response, get_response_for, reissue_with_exact_le,
};

use crate::policy::{Chaining, GetResponseCla, Policy, WrongLe};
use crate::t0::{Direction, Event, Step, T0Engine, T0Error, Tpdu};

/// The largest Ne of an extended Le: `0000` means 65 536.
const MAX_NE: u32 = 65_536;
/// The largest Nc of an extended Lc.
const MAX_NC: usize = 65_535;
/// The largest number of data bytes one TPDU moves.
const TPDU_MAX: u32 = 256;

/// How the `P3` of GET RESPONSE after `61xx` is chosen.
///
/// Source: ISO/IEC 7816-3:2006 §12.2.5 case 4S.3 ("P3 set to the minimum of Nx and Ne") and §12.2.6 d) ("P3 set
/// to the minimum of Nx and Nm", Nm = Ne less the bytes already received) for [`MinNeNx`](Self::MinNeNx);
/// ISO/IEC 7816-4:2005 §5.1.3 ("using SW2 ... as short Le field") and SP 800-73-5 Part 2 §4.2.6 for
/// [`Sw2`](Self::Sw2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetResponseLe {
    /// `P3 = SW2` (`61 00` is 256), repeated while the card answers `61xx`, and the data is never cut at the Ne of
    /// the command. This is the behaviour of [`exchange`](crate::exchange) and of the PIV profile.
    Sw2,
    /// `P3 = min(Nx, Nm)` with Nm the Ne of the command less the bytes already received; the loop stops when Nm is
    /// 0, and the status of the last TPDU is the status of the APDU.
    MinNeNx,
}

/// The driver's rules: the exchange [`Policy`] and the one rule T=0 adds.
///
/// Used from [`Policy`]: `chaining` (whether more than 255 data bytes may go by ENVELOPE), `wrong_le`,
/// `max_get_response`, `get_response_cla`, `short_fields_only` (no case 2E, 3E or 4E) and `channels`.
/// `chain_chunk_len` and `oversize` belong to the exchange layer and are ignored here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct T0Options {
    /// The exchange policy; see the type's documentation for the fields that are read.
    pub policy: Policy,
    /// The `P3` of GET RESPONSE after `61xx`. See [`GetResponseLe`].
    pub get_response_le: GetResponseLe,
}

impl T0Options {
    /// [`Policy::DEFAULT`] and [`GetResponseLe::Sw2`].
    pub const DEFAULT: Self = Self {
        policy: Policy::DEFAULT,
        get_response_le: GetResponseLe::Sw2,
    };

    /// The same options with another GET RESPONSE rule.
    #[must_use]
    pub const fn with_get_response_le(mut self, get_response_le: GetResponseLe) -> Self {
        self.get_response_le = get_response_le;
        self
    }

    /// The same options with another exchange policy.
    #[must_use]
    pub const fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }
}

impl Default for T0Options {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why the driver refused a command or ended without a status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverError {
    /// The engine refused an event or a TPDU; see [`T0Error`]. [`T0Error::Busy`] and
    /// [`T0Error::NoTransaction`] do not end the command.
    Tpdu(T0Error),
    /// `apdu-core` could not encode the command for ENVELOPE (the scratch buffer is too small).
    Apdu(apdu_core::Error),
    /// Le is 0 or above 65 536.
    ///
    /// Source: ISO/IEC 7816-3:2006 §12.2.6 (Ne from 1 to 65 536).
    InvalidLe(u32),
    /// More than 65 535 data bytes.
    ///
    /// Source: ISO/IEC 7816-3:2006 §12.2.7 (Nc from 1 to 65 535).
    DataTooLong(usize),
    /// The command has more than 255 data bytes and the policy says [`Chaining::Never`]. Nothing was sent.
    ChainingNotAllowed {
        /// Length of the command data.
        data_len: usize,
    },
    /// The card went on answering `61xx` (or `9000` to a case 4 command) after the policy's GET RESPONSE limit.
    GetResponseLimit {
        /// The limit that was reached.
        limit: usize,
    },
    /// The class byte refers to a logical channel that [`Policy::channels`] does not allow. Nothing was sent.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
    LogicalChannelNotAllowed {
        /// The channel number in the class byte.
        channel: u8,
    },
    /// The output buffer cannot hold the response data received so far plus the next TPDU's.
    ResponseBufferTooSmall {
        /// Bytes needed in all.
        needed: usize,
        /// Bytes the buffer has.
        available: usize,
    },
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tpdu(e) => write!(f, "TPDU error: {e}"),
            Self::Apdu(e) => write!(f, "APDU error: {e}"),
            Self::InvalidLe(n) => write!(f, "Le {n} is outside 1..=65536"),
            Self::DataTooLong(n) => write!(f, "{n} data bytes exceed 65535"),
            Self::ChainingNotAllowed { data_len } => write!(
                f,
                "{data_len} data bytes need ENVELOPE, which the policy forbids"
            ),
            Self::LogicalChannelNotAllowed { channel } => {
                write!(f, "logical channel {channel} is not allowed for this card")
            }
            Self::GetResponseLimit { limit } => {
                write!(f, "more than {limit} GET RESPONSE commands")
            }
            Self::ResponseBufferTooSmall { needed, available } => {
                write!(f, "response of {needed} bytes does not fit {available}")
            }
        }
    }
}

impl core::error::Error for DriverError {}

impl From<T0Error> for DriverError {
    fn from(e: T0Error) -> Self {
        Self::Tpdu(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The command APDU's own TPDU.
    Main,
    /// An ENVELOPE; `last` when no segment follows.
    Envelope {
        last: bool,
    },
    GetResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Fresh,
    Running,
    Finished,
}

enum Next {
    Tpdu,
    Finish(StatusWord),
}

/// The driver for one command APDU. See the [module documentation](self).
///
/// `'a` is the lifetime of the command data and of the scratch buffer.
#[derive(Debug)]
pub struct T0Driver<'a> {
    opts: T0Options,
    engine: T0Engine,
    state: State,
    /// The CLA of the command APDU.
    cla: u8,
    /// Ne of the command APDU, `None` for cases 1 and 3.
    ne: Option<u32>,
    envelopes: Option<EnvelopeSplitter<'a>>,
    tpdu: Tpdu<'a>,
    kind: Kind,
    /// The command the current TPDU was built from, for the `6Cxx` re-issue.
    cmd: Command<'a>,
    /// May a `6Cxx` to the current TPDU be answered with a re-issue.
    resend_ok: bool,
    /// The current TPDU is already a re-issue.
    resent: bool,
    /// Keep at most this many data bytes of the current TPDU (set on a re-issue).
    cap: Option<usize>,
    /// Response data bytes accepted so far.
    total: usize,
    get_responses: usize,
}

impl<'a> T0Driver<'a> {
    /// Plans the TPDUs of `command` and prepares the first.
    ///
    /// `scratch` receives the extended-form encoding of the command (header, `00`, two-byte Lc, data; the Le is cut
    /// off) when it has more than 255 data bytes and so goes by ENVELOPE; it needs `7 + Nc` bytes then, and may be
    /// empty otherwise.
    ///
    /// # Errors
    ///
    /// [`DriverError::InvalidLe`], [`DriverError::DataTooLong`], [`DriverError::ChainingNotAllowed`],
    /// [`DriverError::Apdu`] (scratch too small; with [`Policy::short_fields_only`], more than 255 data bytes or
    /// an Le above 256), [`DriverError::LogicalChannelNotAllowed`], and the header errors of [`Tpdu`] (CLA `FF`,
    /// INS `6X`, `9X`).
    pub fn new(
        command: Command<'a>,
        options: T0Options,
        scratch: &'a mut [u8],
    ) -> Result<Self, DriverError> {
        if let Some(le) = command.le {
            if le == 0 || le > MAX_NE {
                return Err(DriverError::InvalidLe(le));
            }
        }
        let nc = command.data.len();
        if nc > MAX_NC {
            return Err(DriverError::DataTooLong(nc));
        }
        if options.policy.short_fields_only {
            // Cases 2E, 3E and 4E (§12.1.3) are for cards that state extended Lc and Le.
            if nc > SHORT_MAX_LC {
                return Err(DriverError::Apdu(apdu_core::Error::DataTooLong {
                    len: nc,
                    max: SHORT_MAX_LC,
                }));
            }
            if let Some(le) = command.le {
                if le > SHORT_MAX_LE {
                    return Err(DriverError::Apdu(apdu_core::Error::LeOutOfRange {
                        le,
                        max: SHORT_MAX_LE,
                    }));
                }
            }
        }
        if !options.policy.channels.allows(command.cla) {
            let channel = Class::decode(command.cla).channel().unwrap_or(0);
            return Err(DriverError::LogicalChannelNotAllowed { channel });
        }
        let mut driver = Self {
            opts: options,
            engine: T0Engine::new(),
            state: State::Fresh,
            cla: command.cla,
            ne: command.le,
            envelopes: None,
            tpdu: Tpdu::incoming(command.cla, command.ins, command.p1, command.p2, &[])?,
            kind: Kind::Main,
            cmd: command,
            resend_ok: false,
            resent: false,
            cap: None,
            total: 0,
            get_responses: 0,
        };
        if nc > 255 {
            // Cases 3E.2 and 4E.2.
            if options.policy.chaining == Chaining::Never {
                return Err(DriverError::ChainingNotAllowed { data_len: nc });
            }
            let apdu = Command {
                le: None,
                ..command
            };
            let n = apdu
                .encode_into(Form::Extended, scratch)
                .map_err(DriverError::Apdu)?;
            let bytes: &'a [u8] = scratch;
            let mut splitter =
                EnvelopeSplitter::new(command.cla, EnvelopeKind::CommandApdu, &bytes[..n])
                    .map_err(DriverError::Apdu)?;
            let first = splitter.next();
            driver.envelopes = Some(splitter);
            if let Some(env) = first {
                driver.tpdu = Tpdu::from_command(&env)?;
                driver.cmd = env;
                // 7 + Nc is at least 263 bytes, so a second segment always follows.
                driver.kind = Kind::Envelope { last: false };
            }
        } else if command.data.is_empty() && command.le.is_some() {
            // Cases 2S, 2E.1 and 2E.2: P3 is Ne, or 00 when Ne is above 256 (§12.2.6 case 2E.2).
            let ne = command.le.unwrap_or(1);
            driver.tpdu = Tpdu::outgoing(
                command.cla,
                command.ins,
                command.p1,
                command.p2,
                ne.min(TPDU_MAX),
            )?;
            driver.resend_ok = true;
        } else {
            // Cases 1, 3S, 3E.1, 4S, 4E.1: the Le, if any, is cut off.
            let cut = Command {
                le: None,
                ..command
            };
            driver.tpdu = Tpdu::from_command(&cut)?;
        }
        Ok(driver)
    }

    /// Advances the driver by one event. The first event must be [`Event::Start`].
    ///
    /// `tx` receives the bytes to send (260 bytes always suffice). `out` receives the response data of the whole
    /// APDU and must hold it: the engine needs room for each TPDU's data before it begins that TPDU.
    ///
    /// # Errors
    ///
    /// A [`DriverError`]. Every error except `Tpdu(Busy)` and `Tpdu(NoTransaction)` ends the command.
    pub fn step(
        &mut self,
        event: Event,
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, DriverError> {
        match (self.state, event) {
            (State::Fresh, Event::Start) => self.state = State::Running,
            (State::Running, Event::Start) => return Err(T0Error::Busy.into()),
            (State::Fresh | State::Finished, _) => return Err(T0Error::NoTransaction.into()),
            (State::Running, _) => {}
        }
        let result = self.advance(event, tx, out);
        match result {
            Ok(Step::Done { .. }) | Err(_) => self.state = State::Finished,
            Ok(_) => {}
        }
        result
    }

    fn advance(
        &mut self,
        mut event: Event,
        tx: &mut [u8],
        out: &mut [u8],
    ) -> Result<Step, DriverError> {
        loop {
            let base = self.total;
            let available = out.len();
            let rest = out.get_mut(base..).unwrap_or_default();
            let step = self
                .engine
                .step(&self.tpdu, event, tx, rest)
                .map_err(|e| match e {
                    T0Error::ResponseBufferTooSmall { needed, .. } => {
                        DriverError::ResponseBufferTooSmall {
                            needed: needed + base,
                            available,
                        }
                    }
                    other => DriverError::Tpdu(other),
                })?;
            match step {
                Step::Done { data_len, sw } => match self.after_tpdu(data_len, sw)? {
                    Next::Finish(sw) => {
                        return Ok(Step::Done {
                            data_len: self.total,
                            sw,
                        });
                    }
                    Next::Tpdu => event = Event::Start,
                },
                other => return Ok(other),
            }
        }
    }

    /// Decides what follows a TPDU that ended with `sw` after `data_len` data bytes.
    fn after_tpdu(&mut self, data_len: usize, sw: StatusWord) -> Result<Next, DriverError> {
        let outgoing = self.tpdu.direction() == Direction::Outgoing;
        // Cases 2S.3, 2E.2 b), 4S.2 and 4E.1 b): the same command with P3 = SW2, once.
        if outgoing
            && sw.sw1() == 0x6C
            && self.resend_ok
            && !self.resent
            && self.opts.policy.wrong_le == WrongLe::Resend
        {
            if let Some(again) = reissue_with_exact_le(self.cmd, sw) {
                self.tpdu = Tpdu::from_command(&again)?;
                self.cmd = again;
                self.resent = true;
                // 2S.3: "keeping only the first Ne bytes"
                self.cap = self.ne.map(|n| n as usize);
                return Ok(Next::Tpdu);
            }
        }
        let keep = self.cap.map_or(data_len, |c| data_len.min(c));
        self.total += keep;
        match self.kind {
            Kind::Envelope { last: false } => self.next_envelope(sw),
            Kind::Envelope { last: true } | Kind::Main if !outgoing => self.after_command(sw),
            Kind::Envelope { last: true } | Kind::Main | Kind::GetResponse => {
                self.after_response(sw)
            }
        }
    }

    /// Cases 3E.2 and 4E.2: every segment but the last must answer `9000`; the first that does not (a `6D00` to
    /// the first means ENVELOPE is not supported) is the status of the APDU.
    fn next_envelope(&mut self, sw: StatusWord) -> Result<Next, DriverError> {
        if sw != StatusWord::SUCCESS {
            return Ok(Next::Finish(sw));
        }
        let Some(splitter) = self.envelopes.as_mut() else {
            return Ok(Next::Finish(sw));
        };
        let Some(env) = splitter.next() else {
            return Ok(Next::Finish(sw));
        };
        let last = splitter.size_hint().0 == 0;
        self.tpdu = Tpdu::from_command(&env)?;
        self.cmd = env;
        self.kind = Kind::Envelope { last };
        self.resend_ok = false;
        self.resent = false;
        self.cap = None;
        Ok(Next::Tpdu)
    }

    /// The status after the TPDU that carried the command's data (case 1, 3, 4S, 4E.1, or the last ENVELOPE).
    fn after_command(&mut self, sw: StatusWord) -> Result<Next, DriverError> {
        let Some(ne) = self.ne else {
            // Cases 1 and 3: the response TPDU is mapped without change.
            return Ok(Next::Finish(sw));
        };
        // 4S.1 and 4E.1 a) (SW1 `6X` other than `61`, `62`, `63`), 4S.4 and 4E.1 d) (`62XY`, `63XY`, `9XYZ` other
        // than `9000`) are all "mapped onto the response APDU without any change": they fall through to the end.
        if sw == StatusWord::SUCCESS {
            // 4S.2, 4E.1 b): GET RESPONSE with P3 = C(n), or 00 when Ne is above 256.
            let cmd = get_response(self.get_response_cla(), ne.min(TPDU_MAX));
            return self.send_get_response(cmd, true);
        }
        if sw.sw1() == 0x61 {
            return self.continue_61(sw);
        }
        Ok(Next::Finish(sw))
    }

    /// The status after a TPDU that moved response data: case 2 or GET RESPONSE.
    fn after_response(&mut self, sw: StatusWord) -> Result<Next, DriverError> {
        if sw.sw1() == 0x61 {
            return self.continue_61(sw);
        }
        Ok(Next::Finish(sw))
    }

    /// `61xx`: more data, fetched by GET RESPONSE under [`GetResponseLe`].
    fn continue_61(&mut self, sw: StatusWord) -> Result<Next, DriverError> {
        let cla = self.get_response_cla();
        match self.opts.get_response_le {
            GetResponseLe::Sw2 => match get_response_for(cla, sw) {
                Some(cmd) => self.send_get_response(cmd, false),
                None => Ok(Next::Finish(sw)),
            },
            GetResponseLe::MinNeNx => {
                let ne = self.ne.unwrap_or(0) as usize;
                let nm = ne.saturating_sub(self.total);
                if nm == 0 {
                    return Ok(Next::Finish(sw));
                }
                let Some(cmd) = get_response_for(cla, sw) else {
                    return Ok(Next::Finish(sw));
                };
                let nx = cmd.le.unwrap_or(TPDU_MAX);
                let nm_le = u32::try_from(nm).unwrap_or(MAX_NE);
                self.send_get_response(get_response(cla, nx.min(nm_le)), false)
            }
        }
    }

    fn send_get_response(
        &mut self,
        cmd: Command<'static>,
        resend_ok: bool,
    ) -> Result<Next, DriverError> {
        let limit = self.opts.policy.max_get_response;
        if self.get_responses >= limit {
            return Err(DriverError::GetResponseLimit { limit });
        }
        self.get_responses += 1;
        self.tpdu = Tpdu::from_command(&cmd)?;
        self.cmd = cmd;
        self.kind = Kind::GetResponse;
        self.resend_ok = resend_ok;
        self.resent = false;
        self.cap = None;
        Ok(Next::Tpdu)
    }

    fn get_response_cla(&self) -> u8 {
        match self.opts.policy.get_response_cla {
            GetResponseCla::FollowCommand => self.cla,
            GetResponseCla::Fixed(c) => c,
        }
    }
}
