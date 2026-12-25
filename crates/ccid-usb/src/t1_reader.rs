//! A TPDU level reader with a T=1 card: the T=1 engine over `PC_to_RDR_XfrBlock`.

use apdu_core::t1::{Block, Edc, Params, Pcb, SKind};
use apdu_exchange::t1::{Event, Step, T1Engine, T1Error};
use apdu_exchange::{Capabilities, Transmit};
use ccid_proto::{ErrorKind, IccStatus};

use crate::{ApduLevel, Error, Reader, ReaderInfo, SetupError, UsbBulk};

/// The largest block: NAD, PCB, LEN, 254 bytes of information and a CRC.
/// ISO/IEC 7816-3:2006 §11.3, §11.4.2.
const MAX_BLOCK: usize = 259;
/// NAD, PCB and LEN. ISO/IEC 7816-3:2006 §11.3.1.
const PROLOGUE: usize = 3;
/// The largest information field size. ISO/IEC 7816-3:2006 §11.4.2.
const MAX_IFS: usize = 254;
/// The initial IFSD. ISO/IEC 7816-3:2006 §11.4.2.
const INITIAL_IFSD: u8 = 32;
/// The node address byte when addressing is not used. ISO/IEC 7816-3:2006 §11.3.2.1.
const NAD: u8 = 0;

/// A [`Reader`] at the TPDU level (CCID 1.1 §3.2.1) with a T=1 card in its slot, implementing
/// [`Transmit`] with [`apdu_exchange::t1::T1Engine`]: one block per `XfrBlock` and `DataBlock`
/// (CCID 1.1 §7.4).
///
/// Build it after [`Reader::power_on`] (and [`Reader::set_parameters_from_atr`] where the reader
/// needs it), with the card's T=1 parameters ([`Params::from_atr`]). It holds the sequence
/// numbers of that card's session, so take the reader back with [`into_reader`](Self::into_reader)
/// to power the card off, and build a new one for the next Answer-to-Reset. No PPS is performed.
///
/// * The first exchange is an S(IFS request) with [`ifsd_offer`](Self::ifsd_offer).
/// * A waiting time extension is answered with S(WTX response) and its multiplier goes to the
///   reader in `bBWI` (CCID 1.1 §6.1.4, §7.4).
/// * `ICC_MUTE` with a card present is the engine's time-out and `XFR_PARITY_ERROR` its corrupted
///   block (ISO/IEC 7816-3:2006 §11.6.3); that reading of the two CCID codes is this crate's.
/// * After any other failure the next command resynchronises first (§11.6.3.2 rule 6). A
///   command is never sent twice by this type on its own.
/// * The card's S requests in one command are bounded by [`Reader::max_time_extensions`].
#[derive(Debug)]
pub struct T1Reader<'b, U> {
    reader: Reader<'b, U>,
    params: Params,
    engine: T1Engine,
    ifsd_offer: u8,
    ifsd_sent: bool,
    needs_resync: bool,
    needs_reset: bool,
}

impl<'b, U: UsbBulk> T1Reader<'b, U> {
    /// Wraps `reader` for a card with these T=1 parameters. IFSC and the IFSD offered are limited
    /// to what one message holds (`dwMaxCCIDMessageLength` or the scratch buffer), the IFSD also
    /// by `dwMaxIFSD`.
    ///
    /// # Errors
    ///
    /// [`SetupError::NotTpduLevel`], [`SetupError::T1NotSupported`],
    /// [`SetupError::BlockTooSmall`], or [`SetupError::T1`] for a reserved IFSC. The reader is
    /// dropped with the error.
    pub fn new(reader: Reader<'b, U>, mut params: Params) -> Result<Self, SetupError> {
        let info = reader.info();
        if info.level != ApduLevel::Tpdu {
            return Err(SetupError::NotTpduLevel);
        }
        if !info.protocols.t1() {
            return Err(SetupError::T1NotSupported);
        }
        let epilogue = match params.edc {
            Edc::Lrc => 1,
            Edc::Crc => 2,
        };
        let room = reader.block_room();
        let max_inf = room.saturating_sub(PROLOGUE + epilogue).min(MAX_IFS);
        if max_inf < usize::from(INITIAL_IFSD) {
            return Err(SetupError::BlockTooSmall { room });
        }
        // max_inf is at most 254
        let max_inf = u8::try_from(max_inf).unwrap_or(u8::MAX);
        params.ifsc = params.ifsc.min(max_inf);
        let device = u8::try_from(info.max_ifsd).unwrap_or(u8::MAX);
        // a dwMaxIFSD of 0 says nothing usable: keep the initial value
        let ifsd_offer = if device == 0 {
            INITIAL_IFSD
        } else {
            device.min(max_inf)
        };
        let engine = T1Engine::new(params, NAD).map_err(SetupError::T1)?;
        Ok(Self {
            reader,
            params,
            engine,
            ifsd_offer,
            ifsd_sent: false,
            needs_resync: false,
            needs_reset: false,
        })
    }

    /// The IFSD the S(IFS request) offers.
    #[must_use]
    pub fn ifsd_offer(&self) -> u8 {
        self.ifsd_offer
    }

    /// What the descriptor said about the reader.
    #[must_use]
    pub fn info(&self) -> &ReaderInfo {
        self.reader.info()
    }

    /// Gives the reader back, ending the T=1 session.
    #[must_use]
    pub fn into_reader(self) -> Reader<'b, U> {
        self.reader
    }

    /// Drives one engine transaction from `start` to its end; returns the response length.
    fn run(
        &mut self,
        command: &[u8],
        start: Event<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error<U::Error>> {
        let mut tx = [0u8; MAX_BLOCK];
        let mut requests = 0u32;
        let mut step = self.engine.step(command, start, &mut tx, out);
        loop {
            let (len, multiplier) = match step.map_err(engine_error)? {
                Step::Done { len } => return Ok(len),
                Step::WarmReset => {
                    self.needs_reset = true;
                    return Err(Error::WarmResetRequired);
                }
                Step::Send {
                    len,
                    bwt_multiplier,
                } => (len, bwt_multiplier),
            };
            // bBWI 00h is the plain block waiting time. CCID 1.1 §6.1.4, §7.4.
            let bwi = if multiplier > 1 { multiplier } else { 0 };
            let event = match self.reader.xfr_tpdu(bwi, &tx[..len]) {
                Ok(got) => {
                    let block = self.reader.data(got);
                    // the engine bounds failures, not what a card may ask for or chain
                    match Block::parse(block, self.params.edc).map(|b| (b.pcb, b.inf.len())) {
                        Ok((
                            Pcb::S {
                                kind: SKind::Wtx | SKind::Ifs,
                                response: false,
                            },
                            _,
                        )) => {
                            requests += 1;
                            let limit = self.reader.max_time_extensions();
                            if requests > limit {
                                return Err(Error::TimeExtensionLimit { limit });
                            }
                        }
                        Ok((Pcb::I { more: true, .. }, 0)) => return Err(Error::EmptyChainBlock),
                        _ => {}
                    }
                    Event::Received(block)
                }
                Err(Error::CommandFailed {
                    kind: ErrorKind::IccMute,
                    status,
                    ..
                }) if status.icc_status() != IccStatus::NoIcc => Event::Timeout,
                Err(Error::CommandFailed {
                    kind: ErrorKind::XfrParityError,
                    ..
                }) => Event::Corrupt,
                Err(e) => return Err(e),
            };
            step = self.engine.step(command, event, &mut tx, out);
        }
    }
}

impl<U: UsbBulk> T1Reader<'_, U> {
    /// The whole exchange of one command: resynchronisation if the last one failed, the IFS
    /// request if it is due, the command.
    fn exchange_apdu(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, Error<U::Error>> {
        if self.needs_resync {
            self.engine = T1Engine::new(self.params, NAD).map_err(Error::T1)?;
            match self.run(&[], Event::StartResynch, &mut []) {
                Err(Error::T1(T1Error::Resynchronised)) => {}
                Ok(_) => return Err(Error::WarmResetRequired),
                Err(e) => return Err(e),
            }
            self.needs_resync = false;
            self.ifsd_sent = false;
        }
        if !self.ifsd_sent {
            let offer = self.ifsd_offer;
            self.run(&[], Event::StartIfsRequest(offer), &mut [])?;
            self.ifsd_sent = true;
        }
        self.run(command, Event::Start, response)
    }
}

impl<U: UsbBulk> Transmit for T1Reader<'_, U> {
    type Error = Error<U::Error>;

    fn capabilities(&self) -> Capabilities {
        self.reader.info().capabilities()
    }

    /// One command APDU in, one response APDU out, carried unchanged in chains of I-blocks
    /// (ISO/IEC 7816-3:2006 §12.3). The reader resolves nothing: `61xx` and `6Cxx` come back.
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        if self.needs_reset {
            return Err(Error::WarmResetRequired);
        }
        if command.is_empty() {
            return Err(Error::T1(T1Error::EmptyCommand));
        }
        let result = self.exchange_apdu(command, response);
        match result {
            // after an abortion by the card the sequence numbers are in step (rule 9)
            Ok(_) | Err(Error::WarmResetRequired | Error::T1(T1Error::Aborted)) => {}
            // resynchronised by the engine: IFSD is back at 32
            Err(Error::T1(T1Error::Resynchronised)) => self.ifsd_sent = false,
            Err(_) => self.needs_resync = true,
        }
        result
    }
}

/// The engine's refusal of a response buffer is the crate's usual error.
fn engine_error<E>(e: T1Error) -> Error<E> {
    match e {
        T1Error::ResponseBufferTooSmall { needed, available } => Error::ResponseTooLarge {
            needed,
            capacity: available,
        },
        other => Error::T1(other),
    }
}
