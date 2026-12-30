//! A TPDU level reader with a T=1 card: the T=1 engine over `PC_to_RDR_XfrBlock`.

use crate::proto::{ErrorKind, IccStatus, PinOperation};
use apdu_core::t1::{Block, Edc, Params, Pcb, SKind};
use apdu_exchange::t1::{Event, Step, T1Engine, T1Error};
use apdu_exchange::{Capabilities, Transmit};

use crate::{ApduLevel, Error, Reader, ReaderInfo, SetupError, UsbBulk};

/// The largest block: NAD, PCB, LEN, 254 bytes of information and a CRC.
/// ISO/IEC 7816-3:2006 §11.3, §11.4.2.
const MAX_BLOCK: usize = 259;
/// NAD, PCB and LEN. ISO/IEC 7816-3:2006 §11.3.1.
const PROLOGUE: usize = 3;
/// The largest information field size. ISO/IEC 7816-3:2006 §11.4.2.
const MAX_IFS: usize = 254;
/// The longest response APDU: 65 536 data bytes and SW1-SW2. ISO/IEC 7816-4:2005 §5.1.
const MAX_RESPONSE: usize = 65_538;
/// The initial IFSD. ISO/IEC 7816-3:2006 §11.4.2.
const INITIAL_IFSD: u8 = 32;
/// The node address byte when addressing is not used. ISO/IEC 7816-3:2006 §11.3.2.1.
const NAD: u8 = 0;
/// The longest `abPINOperationDataStructure` built here: `bPINOperation`, 18 bytes of fields
/// (more than either structure has, CCID 1.1 §6.1.11.2, §6.1.11.7) and a 261 byte APDU.
const MAX_PIN_OPERATION: usize = 280;
/// Offset of `bTeoPrologue` in the encoded verification structure, `bPINOperation` being 0.
/// CCID 1.1 §6.1.11.2 (message offset 22).
const VERIFY_TEO: usize = 12;
/// Offset of the first `bMsgIndex` in the encoded modification structure. CCID 1.1 §6.1.11.7
/// (message offset 24).
const MODIFY_TAIL: usize = 14;

/// A `PC_to_RDR_Secure` in progress: the reader sends the command's I-blocks, not the host.
struct PinEntry {
    /// The encoded `abPINOperationDataStructure`.
    operation: [u8; MAX_PIN_OPERATION],
    len: usize,
    /// Where `bTeoPrologue` goes in it.
    teo: usize,
    /// The PCB of the last I-block handed to the reader.
    sent: Option<u8>,
}

impl PinEntry {
    /// `None` when the I-block with this prologue is the first, so the whole operation (now
    /// holding the prologue) makes the reader send it; otherwise the `abData` that does: 05h for
    /// the block already sent, 06h for the next of a chain, and its length.
    /// CCID 1.1 §6.1.11.1, §6.1.11.2, §6.1.11.8.
    fn next(&mut self, prologue: [u8; 3]) -> Option<([u8; 4], usize)> {
        // byte 1 of the prologue is PCB, which carries N(S)
        match self.sent.replace(prologue[1]) {
            None => {
                self.operation[self.teo..self.teo + 3].copy_from_slice(&prologue);
                None
            }
            Some(pcb) if pcb == prologue[1] => Some(([0x05, 0, 0, 0], 1)),
            Some(_) => Some(([0x06, prologue[0], prologue[1], prologue[2]], 4)),
        }
    }
}

/// A [`Reader`] at the TPDU level (CCID 1.1 §3.2.1) with a T=1 card in its slot, implementing
/// [`Transmit`] with [`apdu_exchange::t1::T1Engine`]: one block per `XfrBlock` and `DataBlock`
/// (CCID 1.1 §7.4).
///
/// Build it after [`Reader::power_on`] (and [`Reader::set_parameters_from_atr`] where the reader
/// needs it and no PPS was agreed), with the card's T=1 parameters ([`Params::from_atr`]). It holds the sequence
/// numbers of that card's session, so take the reader back with [`into_reader`](Self::into_reader)
/// to power the card off, and build a new one for the next Answer-to-Reset. A PPS, where the
/// reader leaves it to the host, is [`Reader::negotiate_pps`] before wrapping; PIN entry on the
/// reader's pad is [`secure`](Self::secure).
///
/// * The first exchange is an S(IFS request) with [`ifsd_offer`](Self::ifsd_offer).
/// * A waiting time extension is answered with S(WTX response) and its multiplier goes to the
///   reader in `bBWI` (CCID 1.1 §6.1.4, §7.4).
/// * `ICC_MUTE` with a card present is the engine's time-out and `XFR_PARITY_ERROR` its corrupted
///   block (ISO/IEC 7816-3:2006 §11.6.3); that reading of the two CCID codes is this crate's.
/// * After any other failure the next command resynchronises first (§11.6.3.2 rule 6). A
///   command is never sent twice by this type on its own.
/// * The card's S requests in one command (WTX, IFS and ABORT) are bounded by
///   [`Reader::max_time_extensions`].
/// * The information bytes the card chains in one command, those thrown away after an abortion
///   included, are bounded by the longest response APDU. Both bounds are this crate's: rule 9
///   describes one abortion and sets no number.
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
        mut pin: Option<&mut PinEntry>,
    ) -> Result<usize, Error<U::Error>> {
        let mut tx = [0u8; MAX_BLOCK];
        let mut requests = 0u32;
        let mut received = 0usize;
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
            // bit 8 of PCB is 0 in an I-block (ISO/IEC 7816-3:2006 §11.3.2.2). Under a PIN entry
            // the reader builds it, with the PIN in it, so the engine's copy never goes out.
            let answer = match pin.as_deref_mut() {
                Some(entry) if tx[1] & 0x80 == 0 => match entry.next([tx[0], tx[1], tx[2]]) {
                    Some((data, n)) => self.reader.secure_tpdu(&data[..n]),
                    None => self.reader.secure_tpdu(&entry.operation[..entry.len]),
                },
                _ => self.reader.xfr_tpdu(bwi, &tx[..len]),
            };
            let event = match answer {
                Ok(got) => {
                    let block = self.reader.data(got);
                    // the engine bounds failures, not what a card may ask for or chain
                    match Block::parse(block, self.params.edc).map(|b| (b.pcb, b.inf.len())) {
                        Ok((
                            Pcb::S {
                                kind: SKind::Wtx | SKind::Ifs | SKind::Abort,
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
                        // after an abortion the engine discards these, so `out` does not bound them
                        Ok((Pcb::I { .. }, len)) => {
                            received += len;
                            if received > MAX_RESPONSE {
                                return Err(Error::ResponseTooLarge {
                                    needed: received,
                                    capacity: MAX_RESPONSE,
                                });
                            }
                        }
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
        pin: Option<&mut PinEntry>,
    ) -> Result<usize, Error<U::Error>> {
        if self.needs_resync {
            self.engine = T1Engine::new(self.params, NAD).map_err(Error::T1)?;
            match self.run(&[], Event::StartResynch, &mut [], None) {
                Err(Error::T1(T1Error::Resynchronised)) => {}
                Ok(_) => return Err(Error::WarmResetRequired),
                Err(e) => return Err(e),
            }
            self.needs_resync = false;
            self.ifsd_sent = false;
        }
        if !self.ifsd_sent {
            let offer = self.ifsd_offer;
            self.run(&[], Event::StartIfsRequest(offer), &mut [], None)?;
            self.ifsd_sent = true;
        }
        self.run(command, Event::Start, response, pin)
    }

    /// One command, and the note of what the next one has to do first.
    fn session(
        &mut self,
        command: &[u8],
        response: &mut [u8],
        pin: Option<&mut PinEntry>,
    ) -> Result<usize, Error<U::Error>> {
        if self.needs_reset {
            return Err(Error::WarmResetRequired);
        }
        if command.is_empty() {
            return Err(Error::T1(T1Error::EmptyCommand));
        }
        let result = self.exchange_apdu(command, response, pin);
        match result {
            // after an abortion by the card the sequence numbers are in step (rule 9)
            Ok(_) | Err(Error::WarmResetRequired | Error::T1(T1Error::Aborted)) => {}
            // resynchronised by the engine: IFSD is back at 32
            Err(Error::T1(T1Error::Resynchronised)) => self.ifsd_sent = false,
            Err(_) => self.needs_resync = true,
        }
        result
    }

    /// PIN verification or modification on the reader's pad (`PC_to_RDR_Secure`); the card's
    /// response APDU is copied into `response` and its length returned.
    ///
    /// `operation` is [`PinOperation::Verify`], or [`PinOperation::Modify`] whose
    /// [`tail_layout`](crate::proto::PinModify::tail_layout) can be read (`bNumberMessage` 1 to 3).
    /// Its `bTeoPrologue` is replaced: the reader builds the I-block and computes its EDC, and
    /// the prologue (NAD, PCB, LEN) is this session's (CCID 1.1 §6.1.11.2, §6.1.11.7). `LEN` and
    /// the chaining follow the length of `abPINApdu`, the template the PIN is put into.
    ///
    /// The I-blocks of this command are never sent with `XfrBlock`. An APDU longer than IFSC
    /// goes on with `bPINOperation` 06h, and a block the card asks for again with 05h
    /// (CCID 1.1 §6.1.11.1, §6.1.11.8). A reader may refuse 06h, and then an APDU longer than
    /// IFSC too (CCID 1.1 §6.1.11.9): that is [`Error::CommandFailed`]. 02h and 03h are for
    /// character level readers, and 04h (cancel) cannot be sent while this call waits.
    ///
    /// The `DataBlock` is read as the card's T=1 block; CCID 1.1 §6.1.11.10 names the message
    /// and not its content at the TPDU level.
    ///
    /// # Errors
    ///
    /// [`Error::PinOperationUnsupported`] and [`Error::CommandTooLarge`] (the structure does not
    /// fit one message), nothing sent; otherwise as [`Transmit::transmit`].
    pub fn secure(
        &mut self,
        operation: &PinOperation<'_>,
        response: &mut [u8],
    ) -> Result<usize, Error<U::Error>> {
        let unsupported = Error::PinOperationUnsupported {
            operation: operation.operation(),
        };
        let (apdu, teo) = match operation {
            PinOperation::Verify(v) => (v.apdu, VERIFY_TEO),
            PinOperation::Modify(m) => {
                let Some(tail) = m.tail_layout() else {
                    return Err(unsupported);
                };
                (tail.apdu, MODIFY_TAIL + tail.msg_indices.len())
            }
            _ => return Err(unsupported),
        };
        let mut entry = PinEntry {
            operation: [0; MAX_PIN_OPERATION],
            len: operation.encoded_len(),
            teo,
            sent: None,
        };
        let max = self.reader.block_room().min(MAX_PIN_OPERATION);
        if entry.len > max {
            return Err(Error::CommandTooLarge {
                needed: entry.len,
                max,
            });
        }
        operation
            .encode_into(&mut entry.operation)
            .map_err(Error::Encode)?;
        self.session(apdu, response, Some(&mut entry))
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
        self.session(command, response, None)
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
