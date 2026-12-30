//! A TPDU level reader with a T=0 card: the APDU to TPDU mapping of `apdu-exchange` over
//! `PC_to_RDR_XfrBlock`.
//!
//! At the TPDU level the reader handles the procedure bytes and the characters; the host hands it
//! one command TPDU and gets the data and `SW1 SW2` back (CCID 1.1 §3.2.1, §7.4). The mapping of
//! an APDU onto those TPDUs is [`apdu_exchange::t0_driver::T0Driver`], which drives a character
//! level engine, so this module plays the card to it: it answers the header with the procedure
//! byte that asks for the data, sends the assembled TPDU, and feeds the reader's answer back.

use crate::proto::{ErrorKind, IccStatus};
use apdu_core::Command;
use apdu_exchange::t0::{Event, Step};
use apdu_exchange::t0_driver::{DriverError, T0Driver, T0Options};
use apdu_exchange::{Capabilities, Transmit};

use crate::{ApduLevel, Error, Reader, ReaderInfo, SetupError, UsbBulk};

/// The largest T=0 TPDU: five header bytes and 255 data bytes. CCID 1.1 §6.1.4 (note: "for a
/// TPDU T=0 block is 260 bytes").
const MAX_TPDU: usize = 260;
/// The header `CLA INS P1 P2 P3`. ISO/IEC 7816-3:2006 §10.3.2.
const HEADER: usize = 5;
/// INS of GET RESPONSE. ISO/IEC 7816-3:2006 §12.2.5.
const GET_RESPONSE_INS: u8 = 0xC0;
/// The most data bytes of a command APDU that fit its TPDU. ISO/IEC 7816-3:2006 §12.2.4.
const SHORT_NC: usize = 255;
/// The extended form of a command APDU without Le: header, `00`, two length bytes, data.
/// ISO/IEC 7816-3:2006 §12.1.3.
const EXTENDED_OVERHEAD: usize = 7;

/// A [`Reader`] at the TPDU level (CCID 1.1 §3.2.1) with a T=0 card in its slot, implementing
/// [`Transmit`].
///
/// Build it after [`Reader::power_on`] and, where the reader needs them, [`Reader::negotiate_pps`]
/// or [`Reader::set_parameters_from_atr`]. One command APDU becomes as many command TPDUs as
/// ISO/IEC 7816-3:2006 §12.2 needs, each in one `XfrBlock`, in the formats of CCID 1.1 §3.2.1:
/// `CLA INS P1 P2` alone for case 1, `... Le` to fetch data, `... Lc Data` to send it.
///
/// * `61xx` is followed with GET RESPONSE and `6Cxx` answered by a re-issue here, under the
///   [`T0Options`], so [`Capabilities::reader_resolves`] is true and the `Policy` given to
///   `apdu_exchange::exchange` does not govern them.
/// * More than 255 data bytes go by ENVELOPE and need a buffer
///   ([`with_envelope_buffer`](Self::with_envelope_buffer)); `Policy::chaining` `Never` forbids it.
/// * The response buffer given to `transmit` must hold the whole response APDU and, during a
///   command, as many bytes as each TPDU asks of the card.
/// * A card's NULL procedure byte is a time extension of the reader's (CCID 1.1 §3.2.1), bounded
///   by [`Reader::max_time_extensions`] per TPDU.
/// * A card that stops answering (`ICC_MUTE`, a card still in the slot) aborts the exchange, and
///   the card is deactivated with `PC_to_RDR_IccPowerOff`, as ISO/IEC 7816-3:2006 §6.4 requires
///   for an unresponsive card. The failure returned is the TPDU's, or the `IccPowerOff`'s when
///   that fails too. No warm reset follows: §6.2.3 only permits one. Power the card on again to
///   use it.
#[derive(Debug)]
pub struct T0Reader<'b, 'e, U> {
    reader: Reader<'b, U>,
    options: T0Options,
    envelope: &'e mut [u8],
}

impl<'b, 'e, U: UsbBulk> T0Reader<'b, 'e, U> {
    /// Wraps `reader` for a T=0 card, with these rules for `61xx`, `6Cxx` and ENVELOPE.
    ///
    /// # Errors
    ///
    /// [`SetupError::NotTpduLevel`], [`SetupError::T0NotSupported`], or
    /// [`SetupError::BlockTooSmall`] when one message (the reader's size or the scratch buffer,
    /// less the header) cannot hold a 260 byte TPDU. The reader is dropped with the error.
    pub fn new(reader: Reader<'b, U>, options: T0Options) -> Result<Self, SetupError> {
        let info = reader.info();
        if info.level != ApduLevel::Tpdu {
            return Err(SetupError::NotTpduLevel);
        }
        if !info.protocols.t0() {
            return Err(SetupError::T0NotSupported);
        }
        let room = reader.block_room();
        if room < MAX_TPDU {
            return Err(SetupError::BlockTooSmall { room });
        }
        Ok(Self {
            reader,
            options,
            envelope: Default::default(),
        })
    }

    /// The buffer for the extended form of a command with more than 255 data bytes, which goes by
    /// ENVELOPE: `Nc + 7` bytes.
    #[must_use]
    pub fn with_envelope_buffer(mut self, buffer: &'e mut [u8]) -> Self {
        self.envelope = buffer;
        self
    }

    /// What the descriptor said about the reader.
    #[must_use]
    pub fn info(&self) -> &ReaderInfo {
        self.reader.info()
    }

    /// Gives the reader back.
    #[must_use]
    pub fn into_reader(self) -> Reader<'b, U> {
        self.reader
    }
}

impl<U: UsbBulk> Transmit for T0Reader<'_, '_, U> {
    type Error = Error<U::Error>;

    /// Extended lengths are taken. `max_command` counts the data ENVELOPE can carry with the
    /// buffer given (at least the 255 bytes of one TPDU), plus 9 bytes of header, Lc and Le.
    fn capabilities(&self) -> Capabilities {
        let nc = self
            .envelope
            .len()
            .saturating_sub(EXTENDED_OVERHEAD)
            .clamp(SHORT_NC, 65_535);
        Capabilities::EXTENDED_APDU
            .with_max_command(nc + 9)
            .with_reader_resolves(true)
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        let (apdu, _) = Command::parse(command).map_err(Error::CommandApdu)?;
        // Case 2 is the only one whose first TPDU fetches data (§12.2.3); after it, or after the
        // command data, only GET RESPONSE does (§12.2.5).
        let fetches = apdu.data.is_empty() && apdu.le.is_some();
        let mut driver =
            T0Driver::new(apdu, self.options, &mut *self.envelope).map_err(driver_error)?;
        let mut tx = [0u8; MAX_TPDU];
        let mut first = true;
        let mut step = driver
            .step(Event::Start, &mut tx, response)
            .map_err(driver_error)?;
        loop {
            match step {
                Step::Done { data_len, sw } => {
                    let end = data_len + 2;
                    let capacity = response.len();
                    response
                        .get_mut(data_len..end)
                        .ok_or(Error::ResponseTooLarge {
                            needed: end,
                            capacity,
                        })?
                        .copy_from_slice(&[sw.sw1(), sw.sw2()]);
                    return Ok(end);
                }
                // the driver asks to send a TPDU header
                Step::Send { .. } => {}
                Step::Receive => return Err(Error::T0Response { len: 0 }),
            }
            let mut tpdu = [0u8; MAX_TPDU];
            tpdu[..HEADER].copy_from_slice(&tx[..HEADER]);
            let [_, ins, _, _, p3] = [tpdu[0], tpdu[1], tpdu[2], tpdu[3], tpdu[4]];
            let outgoing = fetches || (!first && ins == GET_RESPONSE_INS);
            first = false;
            let len = if outgoing {
                HEADER
            } else if p3 == 0 {
                // case 1: "the CCID is responsible to add P3=00h" (CCID 1.1 §3.2.1)
                HEADER - 1
            } else {
                let ack = driver
                    .step(Event::Character(ins), &mut tx, response)
                    .map_err(driver_error)?;
                let Step::Send { len } = ack else {
                    return Err(Error::T0Response { len: 0 });
                };
                tpdu[HEADER..HEADER + len].copy_from_slice(&tx[..len]);
                HEADER + len
            };
            let got = match self.reader.xfr_tpdu(0, &tpdu[..len]) {
                Err(
                    mute @ Error::CommandFailed {
                        kind: ErrorKind::IccMute,
                        status,
                        ..
                    },
                ) if status.icc_status() != IccStatus::NoIcc => {
                    self.reader.power_off()?;
                    return Err(mute);
                }
                other => other?,
            };
            let reply = self.reader.data(got);
            let wanted = match (outgoing, p3) {
                (false, _) => 0,
                (true, 0) => 256,
                (true, n) => usize::from(n),
            };
            let Some((data, &[sw1, sw2])) = reply.split_last_chunk::<2>() else {
                return Err(Error::T0Response { len: got });
            };
            // SW1 is 6X or 9X, and 60h is the NULL procedure byte (§10.3.3)
            if data.len() > wanted || !matches!(sw1, 0x61..=0x6F | 0x90..=0x9F) {
                return Err(Error::T0Response { len: got });
            }
            // INS exclusive-or FFh transfers one byte, so a short answer ends cleanly (§10.3.3)
            for &byte in data {
                for character in [ins ^ 0xFF, byte] {
                    driver
                        .step(Event::Character(character), &mut tx, response)
                        .map_err(driver_error)?;
                }
            }
            driver
                .step(Event::Character(sw1), &mut tx, response)
                .map_err(driver_error)?;
            step = driver
                .step(Event::Character(sw2), &mut tx, response)
                .map_err(driver_error)?;
        }
    }
}

/// The driver's refusal of a response buffer is the crate's usual error.
fn driver_error<E>(e: DriverError) -> Error<E> {
    match e {
        DriverError::ResponseBufferTooSmall { needed, available } => Error::ResponseTooLarge {
            needed,
            capacity: available,
        },
        other => Error::T0(other),
    }
}
