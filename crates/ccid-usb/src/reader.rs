//! The reader: sequence numbers, the command and response loop, `Transmit`.

use crate::proto::{
    ClockCommand, ClockStatus, Command, CommandBody, HEADER_LEN, IccStatus, Interrupt, Limits,
    MechanicalFunction, Outcome, PowerSelect, ProtocolParameters, Response, ResponseBody,
    SlotChanges, T0ApduChanges, abort_request_setup, outcome,
};
use apdu_core::Atr;
use apdu_exchange::{Capabilities, Transmit};

use crate::queue::InFlight;
use crate::speed::{default_findex_dindex, non_default_ta1, usable_findex_dindex};
use crate::{
    ApduLevel, AtrParametersError, Error, FiDiChoice, ReaderInfo, SetupError, SlotEvent,
    SlotTracker, UsbBulk, UsbControl, UsbControlIn, UsbInterrupt, parameters_from_atr,
    select_protocol,
};

/// The default bound on time extensions per command. The bound is this crate's; CCID 1.1 §6.2.6
/// sets none.
pub const DEFAULT_MAX_TIME_EXTENSIONS: u32 = 32;

/// How many unrelated Bulk-IN messages an ABORT waits through before it gives up. The bound is
/// this crate's; CCID 1.1 §5.3.1 says the host discards responses of the aborted slot until the
/// matching `RDR_to_PC_SlotStatus` arrives.
const ABORT_DISCARD_LIMIT: u32 = 4;

/// `bmRequestType` of `GET_CLOCK_FREQUENCIES` and `GET_DATA_RATES`: 10100001b, device to host,
/// class request, interface recipient. CCID 1.1 §5.3.2, §5.3.3.
const LIST_BM_REQUEST_TYPE: u8 = 0xA1;
/// `bRequest` of `GET_CLOCK_FREQUENCIES`. CCID 1.1 §5.3, Table 5.3-1.
const GET_CLOCK_FREQUENCIES: u8 = 0x02;
/// `bRequest` of `GET_DATA_RATES`. CCID 1.1 §5.3, Table 5.3-1.
const GET_DATA_RATES: u8 = 0x03;
/// Bytes per list element: a double-word. CCID 1.1 §5.3.2, §5.3.3.
const LIST_ELEMENT: usize = 4;

/// `wLevelParameter` of `PC_to_RDR_XfrBlock` at extended APDU level: the APDU begins and ends in
/// this command. CCID 1.1 §6.1.4.
const LEVEL_BEGINS_AND_ENDS: u16 = 0x0000;
/// The command APDU begins here and continues in the next `XfrBlock`. CCID 1.1 §6.1.4.
const LEVEL_BEGINS_CONTINUES: u16 = 0x0001;
/// This `abData` continues a command APDU and ends it. CCID 1.1 §6.1.4.
const LEVEL_CONTINUES_ENDS: u16 = 0x0002;
/// This `abData` continues a command APDU and another block follows. CCID 1.1 §6.1.4.
const LEVEL_CONTINUES_MORE: u16 = 0x0003;
/// Empty `abData`: the continuation of the response APDU is expected in the next `DataBlock`.
/// CCID 1.1 §6.1.4.
const LEVEL_RESPONSE_WANTED: u16 = 0x0010;

/// `bChainParameter` of `RDR_to_PC_DataBlock` at extended APDU level: the response begins and ends
/// here. CCID 1.1 §6.2.1.
const CHAIN_BEGINS_AND_ENDS: u8 = 0x00;
/// The response begins here and continues. CCID 1.1 §6.2.1.
const CHAIN_BEGINS_CONTINUES: u8 = 0x01;
/// This `abData` continues the response and ends it. CCID 1.1 §6.2.1.
const CHAIN_CONTINUES_ENDS: u8 = 0x02;
/// This `abData` continues the response and another block follows. CCID 1.1 §6.2.1.
const CHAIN_CONTINUES_MORE: u8 = 0x03;
/// Empty `abData`: the continuation of the command APDU is expected in the next `XfrBlock`.
/// CCID 1.1 §6.2.1.
const CHAIN_SEND_NEXT: u8 = 0x10;

/// `bStatus` and `bClockStatus` of a `RDR_to_PC_SlotStatus`, read. CCID 1.1 §6.2.2, §6.2.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotReport {
    /// `bmICCStatus`, bits 1..0 of `bStatus`. CCID 1.1 §6.2.6, Table 6.2-3.
    pub icc_status: IccStatus,
    /// `bClockStatus`, offset 9. CCID 1.1 §6.2.2.
    pub clock_status: ClockStatus,
}

/// `RDR_to_PC_DataRateAndClockFrequency`, read: the slot's current settings. CCID 1.1 §6.2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataRateAndClock {
    /// `dwClockFrequency`, offset 10, in kHz.
    pub clock_khz: u32,
    /// `dwDataRate`, offset 14, in bits per second.
    pub data_rate_bps: u32,
}

/// The command that finished a queued exchange: which slot answered and how many bytes of its
/// response APDU are in the caller's buffer. See [`Reader::poll_response`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completed {
    /// `bSlot` of the answered command.
    pub slot: u8,
    /// Bytes written to the caller's buffer.
    pub len: usize,
}

/// Which message carries a block of data to the reader: the two commands whose `wLevelParameter`
/// chains an APDU (CCID 1.1 §6.1.4, §6.1.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block {
    /// `PC_to_RDR_XfrBlock`.
    Xfr,
    /// `PC_to_RDR_Secure`.
    Secure,
}

/// What `command` leaves behind: the final answer to one command, still in the scratch buffer.
#[derive(Clone, Copy, Debug)]
struct Reply {
    icc_status: IccStatus,
    clock_status: ClockStatus,
    chain: u8,
    data_len: usize,
    /// The protocol data structure of a `RDR_to_PC_Parameters`, CCID 1.1 §6.2.3.
    protocol: Option<ProtocolParameters>,
    /// The settings of a `RDR_to_PC_DataRateAndClockFrequency`, CCID 1.1 §6.2.5.
    rate: Option<DataRateAndClock>,
}

/// What [`Reader::set_parameters_from_atr`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtrParametersOutcome {
    /// `dwFeatures` has 00000040h: the reader picks the parameters and the host must not change
    /// them. Nothing was sent. CCID 1.1 §5.1.
    LeftToReader,
    /// The card is in specific mode (`TA2` present), so it already uses the `Fi`, `Di` of `TA1`,
    /// and the reader cannot run them (see [`Reader::set_parameters_from_atr_within`]). Nothing
    /// was sent: telling the reader other values would not change the card. ISO/IEC 7816-3:2006
    /// §8.3 (a note to Figure 15) recommends that the interface device then warm reset the card
    /// when `can_change_mode` is true, and deactivate it when not; neither is done here.
    BeyondReader {
        /// Bit 8 of `TA2` is 0: the card can leave specific mode. ISO/IEC 7816-3:2006 §8.3.
        can_change_mode: bool,
    },
    /// `SetParameters` was sent and accepted.
    Applied {
        /// The structure that went out.
        sent: ProtocolParameters,
        /// The structure the reader reported back, `None` for `dwLength` 0. CCID 1.1 §6.2.3.
        reported: Option<ProtocolParameters>,
    },
}

/// A CCID reader behind a [`UsbBulk`] pipe.
///
/// Owns the slot number and the `bSeq` counter, verifies what comes back and implements
/// [`Transmit`]. The commands of this type wait for their own answer, so one is in flight at a
/// time; [`Reader::submit`] and [`Reader::poll_response`] queue `XfrBlock`s on different slots
/// up to `bMaxCCIDBusySlots` (CCID 1.1 §3.1.3).
///
/// The `scratch` buffer, supplied by the caller, holds the one CCID message being sent or
/// received (a command is sent before its answer is read, so one buffer serves both). It should
/// be at least [`ReaderInfo::max_message_length`] bytes: an incoming message larger than the
/// buffer is the backend's error (see [`UsbBulk`]).
#[derive(Debug)]
pub struct Reader<'b, U> {
    usb: U,
    info: ReaderInfo,
    scratch: &'b mut [u8],
    slot: u8,
    seq: u8,
    max_time_extensions: u32,
    slots: SlotTracker,
    in_flight: InFlight,
}

impl<'b, U: UsbBulk> Reader<'b, U> {
    /// A reader on slot 0 with sequence number 0 and [`DEFAULT_MAX_TIME_EXTENSIONS`].
    pub fn new(usb: U, info: ReaderInfo, scratch: &'b mut [u8]) -> Self {
        let slots = SlotTracker::new(u16::from(info.max_slot_index) + 1);
        Self {
            usb,
            info,
            scratch,
            slot: 0,
            seq: 0,
            max_time_extensions: DEFAULT_MAX_TIME_EXTENSIONS,
            slots,
            in_flight: InFlight::new(),
        }
    }

    /// Parses `configuration` with [`ReaderInfo::from_configuration`] and builds the reader.
    /// `usb` is dropped when the descriptor is refused; parse first with `ReaderInfo` if the
    /// backend must survive that.
    ///
    /// # Errors
    ///
    /// See [`ReaderInfo::from_configuration`].
    pub fn from_configuration(
        usb: U,
        configuration: &[u8],
        scratch: &'b mut [u8],
    ) -> Result<Self, SetupError> {
        Ok(Self::new(
            usb,
            ReaderInfo::from_configuration(configuration)?,
            scratch,
        ))
    }

    /// What the descriptor said about this reader.
    #[must_use]
    pub fn info(&self) -> &ReaderInfo {
        &self.info
    }

    /// The slot commands go to.
    #[must_use]
    pub fn slot(&self) -> u8 {
        self.slot
    }

    /// Selects the slot commands go to.
    ///
    /// # Errors
    ///
    /// [`SetupError::SlotOutOfRange`] above `bMaxSlotIndex` (CCID 1.1 §5.1).
    pub fn set_slot(&mut self, slot: u8) -> Result<(), SetupError> {
        if slot > self.info.max_slot_index {
            return Err(SetupError::SlotOutOfRange {
                slot,
                max_slot_index: self.info.max_slot_index,
            });
        }
        self.slot = slot;
        Ok(())
    }

    /// The `bSeq` the next command will carry. CCID 1.1 §3.1.3, §6.1.
    #[must_use]
    pub fn next_seq(&self) -> u8 {
        self.seq
    }

    /// The bound on time extensions per command.
    #[must_use]
    pub fn max_time_extensions(&self) -> u32 {
        self.max_time_extensions
    }

    /// Sets the bound on time extensions per command: the N+1th request for more time is
    /// [`Error::TimeExtensionLimit`]. 0 refuses every one.
    pub fn set_max_time_extensions(&mut self, limit: u32) {
        self.max_time_extensions = limit;
    }

    /// Borrows the backend.
    pub fn usb(&mut self) -> &mut U {
        &mut self.usb
    }

    /// Gives the backend back.
    #[must_use]
    pub fn into_usb(self) -> U {
        self.usb
    }

    /// The [`Capabilities`] `apdu-exchange` is told; see [`ReaderInfo::capabilities`].
    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        self.info.capabilities()
    }

    /// The slots that hold a card, as the Interrupt-IN messages read so far reported them (all
    /// empty until [`Reader::poll_slots`] has read a `NotifySlotChange`). CCID 1.1 §6.3.1.
    pub fn slot_states(&self) -> &SlotTracker {
        &self.slots
    }

    /// `PC_to_RDR_IccPowerOn`: powers the slot and copies the ATR, untouched, into `atr`;
    /// returns its length. The ATR is not parsed. CCID 1.1 §6.1.1, §6.2.1.
    ///
    /// # Errors
    ///
    /// [`Error::ResponseTooLarge`] when the ATR does not fit `atr`; otherwise see [`Error`].
    pub fn power_on(
        &mut self,
        power: PowerSelect,
        atr: &mut [u8],
    ) -> Result<usize, Error<U::Error>> {
        let reply = self.command(CommandBody::IccPowerOn {
            power_select: power,
        })?;
        // the host powers the slot on again: an overcurrent mark (CCID 1.1 §6.3.2) is stale
        self.slots.clear_overcurrent(self.slot);
        self.copy_out(reply.data_len, atr, 0)
    }

    /// `PC_to_RDR_IccPowerOn` as [`power_on`](Self::power_on), then parses the answer as an
    /// Answer-to-Reset with [`apdu_core::Atr::parse`] (ISO/IEC 7816-3:2006 §8). The ATR is
    /// copied into `buf` and the returned [`Atr`] borrows it.
    ///
    /// # Errors
    ///
    /// [`Error::AtrNotParsed`] when the reader powered the slot but the bytes are not a
    /// well-formed ATR (the card stays powered and the bytes are in `buf[..len]`); otherwise as
    /// [`power_on`](Self::power_on).
    pub fn power_on_atr<'a>(
        &mut self,
        power: PowerSelect,
        buf: &'a mut [u8],
    ) -> Result<Atr<'a>, Error<U::Error>> {
        let len = self.power_on(power, buf)?;
        Atr::parse(&buf[..len]).map_err(|error| Error::AtrNotParsed { error, len })
    }

    /// `PC_to_RDR_Mechanical`: asks a motorized reader to lock or unlock the card (or to accept,
    /// eject or capture it, which the specification names "for completeness" only). The answer
    /// is a `SlotStatus`. A reader without the function answers "Command Not Supported", which
    /// is [`Error::CommandFailed`]. CCID 1.1 §6.1.12.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn mechanical(
        &mut self,
        function: MechanicalFunction,
    ) -> Result<SlotReport, Error<U::Error>> {
        let reply = self.command(CommandBody::Mechanical { function })?;
        Ok(reply.report())
    }

    /// `PC_to_RDR_Secure`: the reader collects the PIN from its own pad and the answer is the
    /// card's response, copied into `out`; returns its length. `operation` is the whole
    /// `abPINOperationDataStructure` (build it with `crate::proto::PinOperation::encode_into`). At
    /// extended APDU level a structure larger than one message goes out in several `Secure`
    /// messages with `wLevelParameter` 0001h, 0003h, ..., 0002h and a response in several
    /// `DataBlock`s is joined, as for [`Transmit::transmit`]; below it the structure must fit one
    /// message. A time extension is followed (PIN entry is slow; the bound of
    /// [`max_time_extensions`](Self::max_time_extensions) applies). A reader without a PIN pad
    /// answers "Command Not Supported" and a user who gives up gets `PIN_CANCELLED` or
    /// `PIN_TIMEOUT`, both [`Error::CommandFailed`]. CCID 1.1 §6.1.11, §6.1.11.10.
    ///
    /// # Errors
    ///
    /// [`Error::CommandTooLarge`] below extended level; otherwise as [`Transmit::transmit`].
    pub fn secure(&mut self, operation: &[u8], out: &mut [u8]) -> Result<usize, Error<U::Error>> {
        self.block_exchange(Block::Secure, operation, out)
    }

    /// `PC_to_RDR_IccPowerOff`. CCID 1.1 §6.1.2, §6.2.2.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn power_off(&mut self) -> Result<SlotReport, Error<U::Error>> {
        let reply = self.command(CommandBody::IccPowerOff)?;
        Ok(reply.report())
    }

    /// `PC_to_RDR_GetSlotStatus`. CCID 1.1 §6.1.3, §6.2.2.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn slot_status(&mut self) -> Result<SlotReport, Error<U::Error>> {
        let reply = self.command(CommandBody::GetSlotStatus)?;
        Ok(reply.report())
    }

    /// `PC_to_RDR_GetParameters`: the slot's current protocol data structure, `None` when the
    /// reader answers with `dwLength` 0. CCID 1.1 §6.1.5, §6.2.3.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn get_parameters(&mut self) -> Result<Option<ProtocolParameters>, Error<U::Error>> {
        Ok(self.command(CommandBody::GetParameters)?.protocol)
    }

    /// `PC_to_RDR_ResetParameters`: the slot's parameters go back to their defaults and the
    /// resulting structure is returned. A reader that lacks the command answers "Command Not
    /// Supported", which is [`Error::CommandFailed`]. CCID 1.1 §6.1.6, §6.2.3.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn reset_parameters(&mut self) -> Result<Option<ProtocolParameters>, Error<U::Error>> {
        Ok(self.command(CommandBody::ResetParameters)?.protocol)
    }

    /// `PC_to_RDR_SetParameters`: sends the T=0 or T=1 structure and returns the structure the
    /// reader now reports. A refused value changes nothing and is
    /// [`Error::ParametersRefused`]: `bError` is the message offset of the first parameter in
    /// error and `current` the settings the reader keeps (CCID 1.1 §6.2.3). A reader that lacks
    /// the command answers "Command Not Supported" with no structure, which is
    /// [`Error::CommandFailed`]. CCID 1.1 §6.1.7.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn set_parameters(
        &mut self,
        parameters: ProtocolParameters,
    ) -> Result<Option<ProtocolParameters>, Error<U::Error>> {
        Ok(self
            .command(CommandBody::SetParameters(parameters))?
            .protocol)
    }

    /// Derives the T=0 or T=1 structure the ATR implies ([`parameters_from_atr`]) and sends it
    /// with [`set_parameters`](Self::set_parameters), but only when the descriptor says the
    /// reader does not negotiate parameters by itself.
    ///
    /// A reader with `dwFeatures` 00000040h ("automatic parameters negotiation made by the
    /// CCID") is left alone and nothing is sent: "the host shall not try to change the FI, DI,
    /// and protocol currently selected" (CCID 1.1 §5.1). Every other reader gets the structure,
    /// including one with only 00000002h (parameters from the ATR) or 00000080h (automatic PPS
    /// "according to the active parameters", which the host supplies), because CCID 1.1 §6.1.7
    /// leaves to the reader which parameters it lets the driver change; a value it will not
    /// change comes back as [`Error::ParametersRefused`] with the settings it kept. The protocol
    /// is [`select_protocol`]'s and must be in `dwProtocols`. `bClockStop` is 00h unless
    /// `dwFeatures` has 00000100h.
    ///
    /// On a TPDU level reader with neither 00000040h nor 00000080h the PPS is the host's, and a
    /// card in negotiable mode keeps `Fd`, `Dd` until one succeeds (ISO/IEC 7816-3:2006 §6.3.1).
    /// This method has run none, so there `fi_di` is taken as [`FiDiChoice::Default`]. It is for
    /// the outcomes [`PpsOutcome::NotNeeded`](crate::PpsOutcome::NotNeeded) and
    /// [`PpsOutcome::BeyondReader`](crate::PpsOutcome::BeyondReader) of
    /// [`negotiate_pps`](Self::negotiate_pps), which sets the parameters itself otherwise. Do not
    /// call it after [`PpsOutcome::Negotiated`](crate::PpsOutcome::Negotiated): it would tell the
    /// reader `Fd`, `Dd` and the first offered protocol while the card is at what was agreed.
    ///
    /// `bmFindexDindex` never names a pair the reader cannot run: this is
    /// [`set_parameters_from_atr_within`](Self::set_parameters_from_atr_within) with the clocks
    /// and data rate of the class descriptor.
    ///
    /// # Errors
    ///
    /// [`Error::AtrParameters`] (nothing sent) when the ATR gives no structure or the reader
    /// lacks the protocol; otherwise as [`set_parameters`](Self::set_parameters).
    pub fn set_parameters_from_atr(
        &mut self,
        atr: &Atr<'_>,
        fi_di: FiDiChoice,
    ) -> Result<AtrParametersOutcome, Error<U::Error>> {
        self.set_parameters_from_atr_within(atr, fi_di, &[], &[])
    }

    /// [`set_parameters_from_atr`](Self::set_parameters_from_atr) judged against the clock
    /// frequencies (kHz) and data rates (bps) the reader lists, as
    /// [`negotiate_pps_within`](Self::negotiate_pps_within) judges a PPS proposal: the same test,
    /// the same meaning of an empty list, the same effect of `dwFeatures` 00000010h and 00000020h.
    ///
    /// In negotiable mode with [`FiDiChoice::Indicated`], a `TA1` the reader cannot run is
    /// replaced by the fastest pair it can run that a PPS may propose (from `Fd` to `Fi` and
    /// from `Dd` to `Di`, ISO/IEC 7816-3:2006 §9.2), which is what a reader with 00000080h then
    /// proposes, or by `Fd`, `Dd` (`11h`, `01h` for a card whose `f (max.)` is 4 MHz) when there
    /// is none. In specific mode nothing can be replaced:
    /// [`AtrParametersOutcome::BeyondReader`].
    ///
    /// # Errors
    ///
    /// As [`set_parameters_from_atr`](Self::set_parameters_from_atr).
    pub fn set_parameters_from_atr_within(
        &mut self,
        atr: &Atr<'_>,
        fi_di: FiDiChoice,
        clocks_khz: &[u32],
        data_rates_bps: &[u32],
    ) -> Result<AtrParametersOutcome, Error<U::Error>> {
        let features = self.info.features;
        if features.auto_param_negotiation() {
            return Ok(AtrParametersOutcome::LeftToReader);
        }
        let t = select_protocol(atr).map_err(Error::AtrParameters)?;
        let offered = if t == 0 {
            self.info.protocols.t0()
        } else {
            self.info.protocols.t1()
        };
        if !offered {
            return Err(Error::AtrParameters(
                AtrParametersError::ProtocolNotSupportedByReader { t },
            ));
        }
        // no PPS has run, and none will unless the host runs it (§6.3.1; CCID 1.1 §5.1)
        let fi_di = if self.info.level == ApduLevel::Tpdu && !features.auto_pps() {
            FiDiChoice::Default
        } else {
            fi_di
        };
        let mut sent = parameters_from_atr(atr, t, fi_di, features.clock_stop())
            .map_err(Error::AtrParameters)?;
        let findex_dindex = match &mut sent {
            ProtocolParameters::T0(p) => &mut p.findex_dindex,
            ProtocolParameters::T1(p) => &mut p.findex_dindex,
        };
        // a card in specific mode uses TA1 whatever was asked
        let asked = non_default_ta1(atr)
            .filter(|_| atr.specific_mode().is_some() || fi_di == FiDiChoice::Indicated);
        if let Some(ta1) = asked {
            let indicated = atr
                .fi_di()
                .map_err(|e| Error::AtrParameters(AtrParametersError::ReservedFiDi(e)))?;
            let usable =
                usable_findex_dindex(&self.info, ta1, indicated, clocks_khz, data_rates_bps);
            match atr.specific_mode() {
                Some(mode) if usable != Some(ta1) => {
                    return Ok(AtrParametersOutcome::BeyondReader {
                        can_change_mode: mode.can_change_mode,
                    });
                }
                _ => *findex_dindex = usable.unwrap_or_else(|| default_findex_dindex(atr)),
            }
        }
        let reported = self.set_parameters(sent)?;
        Ok(AtrParametersOutcome::Applied { sent, reported })
    }

    /// `PC_to_RDR_T0APDU`: changes the class byte of the GET RESPONSE and ENVELOPE commands the
    /// reader sends for this slot. A bit of `changes` that is clear selects the default of the
    /// class descriptor; `FFh` in a class byte echoes the class byte of the APDU. The slot
    /// returns to the defaults when it is powered off. CCID 1.1 §6.1.10, §6.2.2.
    ///
    /// # Errors
    ///
    /// See [`Error`]; a reader that lacks the command answers "Command Not Supported", which is
    /// [`Error::CommandFailed`].
    pub fn t0_apdu(
        &mut self,
        changes: T0ApduChanges,
        class_get_response: u8,
        class_envelope: u8,
    ) -> Result<SlotReport, Error<U::Error>> {
        let reply = self.command(CommandBody::T0Apdu {
            changes,
            class_get_response,
            class_envelope,
        })?;
        Ok(reply.report())
    }

    /// `PC_to_RDR_SetDataRateAndClockFrequency`: asks for `clock_khz` and `data_rate_bps` and
    /// returns what the reader now uses, which may differ from the request. With automatic
    /// features on, the forced values are discarded and the active ones returned. CCID 1.1
    /// §6.1.14, §6.2.5.
    ///
    /// # Errors
    ///
    /// See [`Error`]; a reader that lacks the command answers "Command Not Supported", which is
    /// [`Error::CommandFailed`].
    pub fn set_data_rate_and_clock_frequency(
        &mut self,
        clock_khz: u32,
        data_rate_bps: u32,
    ) -> Result<DataRateAndClock, Error<U::Error>> {
        let reply = self.command(CommandBody::SetDataRateAndClockFrequency {
            clock_khz,
            data_rate_bps,
        })?;
        // the response parser guarantees the type, so the rate is there
        reply.rate.ok_or(Error::UnexpectedMessage {
            expected: crate::proto::message_type::RDR_TO_PC_DATA_RATE_AND_CLOCK_FREQUENCY,
            got: 0,
        })
    }

    /// `PC_to_RDR_Escape`: `data` goes to the reader's control logic untouched and the answer's
    /// `abData` is copied, untouched, into `out`; returns its length. The bytes mean whatever
    /// the manufacturer says. CCID 1.1 §6.1.8, §6.2.4.
    ///
    /// # Errors
    ///
    /// [`Error::CommandTooLarge`] when `data` exceeds `dwMaxCCIDMessageLength` minus 10 (nothing
    /// is sent); [`Error::ResponseTooLarge`] when the answer does not fit `out`; otherwise see
    /// [`Error`].
    pub fn escape(&mut self, data: &[u8], out: &mut [u8]) -> Result<usize, Error<U::Error>> {
        let max = self.info.max_data_per_message();
        if data.len() > max {
            return Err(Error::CommandTooLarge {
                needed: data.len(),
                max,
            });
        }
        let reply = self.command(CommandBody::Escape { data })?;
        self.copy_out(reply.data_len, out, 0)
    }

    /// `PC_to_RDR_IccClock`: restarts the clock, or stops it in the state the slot's `bClockStop`
    /// allows. The answer's `bClockStatus` is reported. CCID 1.1 §6.1.9, §6.2.2.
    ///
    /// # Errors
    ///
    /// See [`Error`].
    pub fn icc_clock(&mut self, command: ClockCommand) -> Result<SlotReport, Error<U::Error>> {
        let reply = self.command(CommandBody::IccClock { command })?;
        Ok(reply.report())
    }

    /// Takes the sequence number for the next command and advances the counter, wrapping from
    /// `FFh` to 00h. CCID 1.1 §6.1 (`bSeq` is 00-FFh).
    fn take_seq(&mut self) -> u8 {
        let seq = self.seq;
        self.seq = seq.wrapping_add(1);
        seq
    }

    /// The limits the response parser applies: the reader's own message size. CCID 1.1 §5.1.
    fn limits(&self) -> Limits {
        Limits {
            max_message_len: usize::try_from(self.info.max_message_length).unwrap_or(usize::MAX),
            ..Limits::default()
        }
    }

    /// Reads one Bulk-IN transfer into the scratch buffer, skipping one stray ZLP.
    fn read_message(&mut self) -> Result<usize, Error<U::Error>> {
        let mut skipped = false;
        loop {
            let n = self.usb.bulk_in(self.scratch).map_err(Error::Transport)?;
            if n > self.scratch.len() {
                return Err(Error::TransportLength {
                    reported: n,
                    capacity: self.scratch.len(),
                });
            }
            if n == 0 {
                if skipped {
                    return Err(Error::ZeroLengthTransfer);
                }
                skipped = true;
                continue;
            }
            return Ok(n);
        }
    }

    /// Encodes `cmd` into the scratch buffer and sends it.
    fn send(&mut self, cmd: &Command<'_>) -> Result<(), Error<U::Error>> {
        let capacity = self.scratch.len();
        let n = cmd.encode_into(self.scratch).map_err(|e| match e {
            crate::proto::Error::BufferTooSmall { needed } => {
                Error::BufferTooSmall { needed, capacity }
            }
            other => Error::Encode(other),
        })?;
        self.usb
            .bulk_out(&self.scratch[..n])
            .map_err(Error::Transport)
    }

    /// Sends one command and returns its final answer, following time extensions.
    ///
    /// Verifies `bSlot`, `bSeq` and the message type of every Bulk-IN message, treats
    /// `bmCommandStatus` 2 as "read the next message for the same command" (CCID 1.1 §3.1.3,
    /// §6.2.6), and maps status 1 and 3 to errors. The answer's data stays in the scratch buffer
    /// at `HEADER_LEN..HEADER_LEN + data_len`.
    fn command(&mut self, body: CommandBody<'_>) -> Result<Reply, Error<U::Error>> {
        if self.in_flight.count() > 0 {
            return Err(Error::CommandsPending {
                count: self.in_flight.count(),
            });
        }
        let cmd = Command {
            slot: self.slot,
            seq: self.take_seq(),
            body,
        };
        self.send(&cmd)?;
        let limits = self.limits();
        let mut extensions = 0u32;
        loop {
            let n = self.read_message()?;
            let response = Response::parse(&self.scratch[..n], &limits).map_err(|e| match e {
                crate::proto::Error::Truncated { needed, have } => {
                    Error::Interrupted { needed, have }
                }
                other => Error::Frame(other),
            })?;
            if response.slot != cmd.slot {
                return Err(Error::SlotMismatch {
                    expected: cmd.slot,
                    got: response.slot,
                });
            }
            if response.seq != cmd.seq {
                return Err(Error::SeqMismatch {
                    expected: cmd.seq,
                    got: response.seq,
                });
            }
            let expected = cmd.body.response_type();
            let got = response.body.message_type();
            if got != expected {
                return Err(Error::UnexpectedMessage { expected, got });
            }
            match outcome(response.status, response.error) {
                Outcome::Ok => return Ok(Reply::of(&response)),
                Outcome::TimeExtension { .. } => {
                    extensions += 1;
                    if extensions > self.max_time_extensions {
                        return Err(Error::TimeExtensionLimit {
                            limit: self.max_time_extensions,
                        });
                    }
                }
                Outcome::Failed(kind) => {
                    // CCID 1.1 §6.2.3: a refused SetParameters still reports the unchanged
                    // settings
                    let is_set = matches!(cmd.body, CommandBody::SetParameters(_));
                    if let (
                        true,
                        ResponseBody::Parameters {
                            protocol: Some(current),
                        },
                    ) = (is_set, &response.body)
                    {
                        return Err(Error::ParametersRefused {
                            status: response.status,
                            error: response.error,
                            kind,
                            current: *current,
                        });
                    }
                    return Err(Error::CommandFailed {
                        status: response.status,
                        error: response.error,
                        kind,
                    });
                }
                Outcome::RfuStatus => return Err(Error::ReservedCommandStatus(response.status)),
            }
        }
    }

    /// One T=1 block out in a `PC_to_RDR_XfrBlock` (`wLevelParameter` 0000h, RFU at TPDU
    /// level) and the card's block back: its length, the bytes being [`data`](Self::data).
    /// `bwi` is `bBWI`. CCID 1.1 §3.2.1, §6.1.4, §7.4.
    pub(crate) fn xfr_tpdu(&mut self, bwi: u8, block: &[u8]) -> Result<usize, Error<U::Error>> {
        let max = self.block_room();
        if block.len() > max {
            return Err(Error::CommandTooLarge {
                needed: block.len(),
                max,
            });
        }
        let reply = self.command(CommandBody::XfrBlock {
            bwi,
            level_parameter: LEVEL_BEGINS_AND_ENDS,
            data: block,
        })?;
        Ok(reply.data_len)
    }

    /// One `PC_to_RDR_Secure` at TPDU level (`bBWI` and `wLevelParameter` 0) and the length of
    /// the answer, the bytes being [`data`](Self::data). The caller has checked that `operation`
    /// fits one message. CCID 1.1 §6.1.11.
    pub(crate) fn secure_tpdu(&mut self, operation: &[u8]) -> Result<usize, Error<U::Error>> {
        Ok(self
            .block(Block::Secure, LEVEL_BEGINS_AND_ENDS, operation)?
            .data_len)
    }

    /// The first `len` data bytes of the message in the scratch buffer.
    pub(crate) fn data(&self, len: usize) -> &[u8] {
        &self.scratch[HEADER_LEN..HEADER_LEN + len]
    }

    /// Copies `len` data bytes of the message in the scratch buffer to `out[at..]`; returns the
    /// new end.
    fn copy_out(&self, len: usize, out: &mut [u8], at: usize) -> Result<usize, Error<U::Error>> {
        let end = at.saturating_add(len);
        if end > out.len() {
            return Err(Error::ResponseTooLarge {
                needed: end,
                capacity: out.len(),
            });
        }
        out[at..end].copy_from_slice(&self.scratch[HEADER_LEN..HEADER_LEN + len]);
        Ok(end)
    }

    /// The most data one `XfrBlock` can carry here: the reader's message size, or the scratch
    /// buffer if that is smaller, minus the header.
    pub(crate) fn block_room(&self) -> usize {
        let message = usize::try_from(self.info.max_message_length)
            .unwrap_or(usize::MAX)
            .min(self.scratch.len());
        message.saturating_sub(HEADER_LEN)
    }

    /// Sends the command APDU in as many `XfrBlock`s as the reader's message size needs, at
    /// extended APDU level. CCID 1.1 §6.1.4 (`wLevelParameter`), §6.2.1 (`bChainParameter` 10h
    /// after every block but the last). Returns the reply to the last block.
    fn send_chained(
        &mut self,
        kind: Block,
        command: &[u8],
        room: usize,
    ) -> Result<Reply, Error<U::Error>> {
        let mut sent = 0;
        loop {
            let remaining = command.len() - sent;
            let take = remaining.min(room);
            let first = sent == 0;
            let last = take == remaining;
            let level_parameter = match (first, last) {
                (true, true) => LEVEL_BEGINS_AND_ENDS,
                (true, false) => LEVEL_BEGINS_CONTINUES,
                (false, false) => LEVEL_CONTINUES_MORE,
                (false, true) => LEVEL_CONTINUES_ENDS,
            };
            let reply = self.block(kind, level_parameter, &command[sent..sent + take])?;
            sent += take;
            if last {
                return Ok(reply);
            }
            if reply.chain != CHAIN_SEND_NEXT || reply.data_len != 0 {
                return Err(Error::UnexpectedChain { chain: reply.chain });
            }
        }
    }
}

impl Reply {
    /// The answer of a message whose `bmCommandStatus` is 0.
    fn of(response: &Response<'_>) -> Self {
        let mut protocol = None;
        let mut rate = None;
        let (chain, data_len, clock_status) = match response.body {
            ResponseBody::DataBlock {
                chain_parameter,
                data,
            } => (chain_parameter, data.len(), ClockStatus::Running),
            ResponseBody::SlotStatus { clock_status } => (0, 0, clock_status),
            // CCID 1.1 §6.2.4: the manufacturer's bytes, kept in the scratch buffer
            ResponseBody::Escape { data } => (0, data.len(), ClockStatus::Running),
            ResponseBody::Parameters { protocol: p } => {
                protocol = p;
                (0, 0, ClockStatus::Running)
            }
            ResponseBody::DataRateAndClockFrequency {
                clock_khz,
                data_rate_bps,
            } => {
                rate = Some(DataRateAndClock {
                    clock_khz,
                    data_rate_bps,
                });
                (0, 0, ClockStatus::Running)
            }
        };
        Self {
            icc_status: response.status.icc_status(),
            clock_status,
            chain,
            data_len,
            protocol,
            rate,
        }
    }
}

impl Reply {
    fn report(self) -> SlotReport {
        SlotReport {
            icc_status: self.icc_status,
            clock_status: self.clock_status,
        }
    }
}

impl<U: UsbBulk> Transmit for Reader<'_, U> {
    type Error = Error<U::Error>;

    fn capabilities(&self) -> Capabilities {
        self.info.capabilities()
    }

    /// One command APDU in, one response APDU out, by `PC_to_RDR_XfrBlock` and
    /// `RDR_to_PC_DataBlock`. CCID 1.1 §6.1.4, §6.2.1, §7.3.
    ///
    /// At short APDU level the command must fit one message (`dwMaxCCIDMessageLength` minus 10).
    /// At extended APDU level a larger command is sent in several blocks and a response that
    /// arrives in several blocks is joined, with the `wLevelParameter` and `bChainParameter`
    /// values of CCID 1.1 §6.1.4 and §6.2.1. A `61xx` or `6Cxx` the reader passes on is returned as it
    /// is; [`ReaderInfo::capabilities`] leaves it to the caller to act on.
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        self.block_exchange(Block::Xfr, command, response)
    }
}

impl<U: UsbBulk> Reader<'_, U> {
    /// Sends one `XfrBlock` or `Secure` message and returns its final answer.
    fn block(
        &mut self,
        kind: Block,
        level_parameter: u16,
        data: &[u8],
    ) -> Result<Reply, Error<U::Error>> {
        self.command(match kind {
            Block::Xfr => CommandBody::XfrBlock {
                bwi: 0,
                level_parameter,
                data,
            },
            Block::Secure => CommandBody::Secure {
                bwi: 0,
                level_parameter,
                data,
            },
        })
    }

    /// The exchange of [`Transmit::transmit`], for `kind`: `data` in, the joined answer out.
    fn block_exchange(
        &mut self,
        kind: Block,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, Error<U::Error>> {
        if self.info.level == ApduLevel::Tpdu {
            return Err(Error::TpduLevel);
        }
        let limit = self.info.max_data_per_message();
        let extended = self.info.level == ApduLevel::Extended;
        if !extended && command.len() > limit {
            return Err(Error::CommandTooLarge {
                needed: command.len(),
                max: limit,
            });
        }

        // At extended level the block is also limited by the scratch buffer, so a small buffer
        // makes more blocks; at short level the command is one block or nothing.
        let room = if extended { self.block_room() } else { limit };
        let mut reply = if command.len() <= room {
            self.block(kind, LEVEL_BEGINS_AND_ENDS, command)?
        } else if room == 0 {
            return Err(Error::BufferTooSmall {
                needed: HEADER_LEN + 1,
                capacity: self.scratch.len(),
            });
        } else {
            self.send_chained(kind, command, room)?
        };

        let mut got = 0;
        let mut continuing = false;
        loop {
            // Below extended level bChainParameter is RFU and 00h. CCID 1.1 §6.2.1.
            let chain = if extended {
                reply.chain
            } else {
                CHAIN_BEGINS_AND_ENDS
            };
            let last = match (continuing, chain) {
                (false, CHAIN_BEGINS_AND_ENDS) | (true, CHAIN_CONTINUES_ENDS) => true,
                (false, CHAIN_BEGINS_CONTINUES) | (true, CHAIN_CONTINUES_MORE) => false,
                _ => return Err(Error::UnexpectedChain { chain }),
            };
            if !last && reply.data_len == 0 {
                return Err(Error::EmptyChainBlock);
            }
            got = self.copy_out(reply.data_len, response, got)?;
            if last {
                return Ok(got);
            }
            continuing = true;
            reply = self.block(kind, LEVEL_RESPONSE_WANTED, &[])?;
        }
    }
}

impl<U: UsbBulk> Reader<'_, U> {
    /// How many slots have a queued command in flight (see [`submit`](Self::submit)).
    #[must_use]
    pub fn busy_slots(&self) -> usize {
        self.in_flight.count()
    }

    /// Whether a queued command is in flight on `slot`.
    #[must_use]
    pub fn is_busy(&self, slot: u8) -> bool {
        self.in_flight.is_busy(slot)
    }

    /// Sends the command APDU `command` to `slot` as one `XfrBlock` (`wLevelParameter` 0000h)
    /// and returns without reading the answer, so that commands for several slots can be in
    /// flight at once: the host sends up to `bMaxCCIDBusySlots` commands, each to a different
    /// idle slot, and keeps track of the busy slots itself. Returns the `bSeq` used. Collect the
    /// answers with [`poll_response`](Self::poll_response). CCID 1.1 §3.1.3.
    ///
    /// Nothing is sent when the slot is above `bMaxSlotIndex`, the APDU does not fit one message
    /// (`dwMaxCCIDMessageLength` minus 10, or the scratch buffer; a queued command is never
    /// chained), the slot is already busy, or `bMaxCCIDBusySlots` slots are busy. While any queued
    /// command is in flight the commands that wait for their own answer are refused with
    /// [`Error::CommandsPending`].
    ///
    /// # Errors
    ///
    /// [`Error::SlotOutOfRange`], [`Error::CommandTooLarge`], [`Error::SlotBusy`],
    /// [`Error::TooManyBusySlots`] (all before anything is sent); [`Error::BufferTooSmall`] or
    /// the backend's error when sending.
    pub fn submit(&mut self, slot: u8, command: &[u8]) -> Result<u8, Error<U::Error>> {
        self.submit_block(Block::Xfr, slot, command)
    }

    /// Sends the `abPINOperationDataStructure` `operation` to `slot` as one `PC_to_RDR_Secure`
    /// (`wLevelParameter` 0000h) and returns without reading the answer, so that a PIN entry
    /// that waits for the user does not hold up a command for another slot. Everything said of
    /// [`submit`](Self::submit) applies: the same checks come before anything is sent, the
    /// structure is never chained (so it must fit one message), and the answer, the
    /// `RDR_to_PC_DataBlock` of CCID 1.1 §6.1.11.10, is collected with
    /// [`poll_response`](Self::poll_response). CCID 1.1 §3.1.3, §6.1.11.
    ///
    /// CCID 1.1 does not say whether a reader takes a second `Secure` (for example
    /// `bPINOperation` 04h, cancel) for a slot whose PIN entry is pending: §3.1.3 says a slot
    /// accepts one command at a time, so this crate refuses it with [`Error::SlotBusy`]; the
    /// way to stop a pending entry that the standard names is [`abort`](Self::abort).
    ///
    /// # Errors
    ///
    /// As [`submit`](Self::submit).
    pub fn submit_secure(&mut self, slot: u8, operation: &[u8]) -> Result<u8, Error<U::Error>> {
        self.submit_block(Block::Secure, slot, operation)
    }

    /// Sends one `XfrBlock` or `Secure` message without waiting for the answer.
    fn submit_block(
        &mut self,
        kind: Block,
        slot: u8,
        command: &[u8],
    ) -> Result<u8, Error<U::Error>> {
        if self.info.level == ApduLevel::Tpdu {
            return Err(Error::TpduLevel);
        }
        if slot > self.info.max_slot_index {
            return Err(Error::SlotOutOfRange {
                slot,
                max_slot_index: self.info.max_slot_index,
            });
        }
        let max = self.info.max_data_per_message().min(self.block_room());
        if command.len() > max {
            return Err(Error::CommandTooLarge {
                needed: command.len(),
                max,
            });
        }
        if self.in_flight.is_busy(slot) {
            return Err(Error::SlotBusy { slot });
        }
        // bMaxCCIDBusySlots is 1 or more (CCID 1.1 §5.1); a descriptor that says 0 is read as 1
        let max_busy = self.info.max_busy_slots.max(1);
        if self.in_flight.count() >= usize::from(max_busy) {
            return Err(Error::TooManyBusySlots { max: max_busy });
        }
        let seq = self.take_seq();
        let cmd = Command {
            slot,
            seq,
            body: match kind {
                Block::Xfr => CommandBody::XfrBlock {
                    bwi: 0,
                    level_parameter: LEVEL_BEGINS_AND_ENDS,
                    data: command,
                },
                Block::Secure => CommandBody::Secure {
                    bwi: 0,
                    level_parameter: LEVEL_BEGINS_AND_ENDS,
                    data: command,
                },
            },
        };
        self.send(&cmd)?;
        self.in_flight.begin(slot, seq);
        Ok(seq)
    }

    /// Reads Bulk-IN until one queued command is answered, copies its response APDU into `out`
    /// and says which slot it was. Time extensions are followed (each slot counts its own, bound
    /// [`max_time_extensions`](Self::max_time_extensions)). The slot of a command that is
    /// answered, whether with data or with a failure, is idle again.
    ///
    /// The message must be the `DataBlock` of the command in flight on its `bSlot` with that
    /// command's `bSeq`; a response APDU in several blocks (`bChainParameter` other than 00h) is
    /// not supported on the queue and is [`Error::UnexpectedChain`], with the slot left busy. A
    /// response that does not fit `out` is lost and the slot is idle again.
    ///
    /// # Errors
    ///
    /// [`Error::NothingPending`] when nothing is in flight; [`Error::NotPending`],
    /// [`Error::SeqMismatch`], [`Error::UnexpectedMessage`], [`Error::Interrupted`],
    /// [`Error::TimeExtensionLimit`] (all leave the slot busy: abort it);
    /// [`Error::CommandFailed`], [`Error::ReservedCommandStatus`] (the slot is idle);
    /// [`Error::ResponseTooLarge`]; otherwise see [`Error`].
    pub fn poll_response(&mut self, out: &mut [u8]) -> Result<Completed, Error<U::Error>> {
        if self.in_flight.count() == 0 {
            return Err(Error::NothingPending);
        }
        let limits = self.limits();
        let extended = self.info.level == ApduLevel::Extended;
        loop {
            let n = self.read_message()?;
            let response = Response::parse(&self.scratch[..n], &limits).map_err(|e| match e {
                crate::proto::Error::Truncated { needed, have } => {
                    Error::Interrupted { needed, have }
                }
                other => Error::Frame(other),
            })?;
            let slot = response.slot;
            if !self.in_flight.is_busy(slot) {
                return Err(Error::NotPending { slot });
            }
            let expected = self.in_flight.seq_of(slot);
            if response.seq != expected {
                return Err(Error::SeqMismatch {
                    expected,
                    got: response.seq,
                });
            }
            let want = crate::proto::message_type::RDR_TO_PC_DATA_BLOCK;
            let got = response.body.message_type();
            if got != want {
                return Err(Error::UnexpectedMessage {
                    expected: want,
                    got,
                });
            }
            match outcome(response.status, response.error) {
                Outcome::Ok => {
                    let reply = Reply::of(&response);
                    if extended && reply.chain != CHAIN_BEGINS_AND_ENDS {
                        return Err(Error::UnexpectedChain { chain: reply.chain });
                    }
                    self.in_flight.finish(slot);
                    let len = self.copy_out(reply.data_len, out, 0)?;
                    return Ok(Completed { slot, len });
                }
                Outcome::TimeExtension { .. } => {
                    if !self.in_flight.extend(slot, self.max_time_extensions) {
                        return Err(Error::TimeExtensionLimit {
                            limit: self.max_time_extensions,
                        });
                    }
                }
                Outcome::Failed(kind) => {
                    self.in_flight.finish(slot);
                    return Err(Error::CommandFailed {
                        status: response.status,
                        error: response.error,
                        kind,
                    });
                }
                Outcome::RfuStatus => {
                    self.in_flight.finish(slot);
                    return Err(Error::ReservedCommandStatus(response.status));
                }
            }
        }
    }
}

impl<U: UsbControl> Reader<'_, U> {
    /// Aborts the command in progress on this slot: the class ABORT request on the control pipe,
    /// then `PC_to_RDR_Abort` on Bulk-OUT with the same `bSlot` and `bSeq`, then reads Bulk-IN
    /// until the `RDR_to_PC_SlotStatus` with that `bSeq` arrives, discarding the answers of the
    /// aborted command. CCID 1.1 §5.3.1, §6.1.13. A queued command on this slot is idle again
    /// once the abort is acknowledged; queued commands on other slots make it
    /// [`Error::CommandsPending`], nothing sent.
    ///
    /// # Errors
    ///
    /// [`Error::AbortNotAcknowledged`] when no matching `SlotStatus` arrives within a few
    /// messages; [`Error::CommandFailed`] when it reports a failure; otherwise see [`Error`].
    pub fn abort(&mut self) -> Result<(), Error<U::Error>> {
        // the answers of other slots' queued commands would be discarded with the aborted one's
        if self.in_flight.any_other_than(self.slot) {
            return Err(Error::CommandsPending {
                count: self.in_flight.count(),
            });
        }
        let seq = self.take_seq();
        let setup = abort_request_setup(self.slot, seq, u16::from(self.info.interface_number));
        self.usb
            .control_out_no_data(setup)
            .map_err(Error::Transport)?;
        let cmd = Command {
            slot: self.slot,
            seq,
            body: CommandBody::Abort,
        };
        self.send(&cmd)?;
        let limits = self.limits();
        for _ in 0..=ABORT_DISCARD_LIMIT {
            let n = self.read_message()?;
            let response = match Response::parse(&self.scratch[..n], &limits) {
                Ok(response) => response,
                // CCID 1.1 §5.3.1: the reader may finish the response in flight or cut it short
                // ("interrupted", §6.2.7); either way the host discards it until the SlotStatus.
                Err(crate::proto::Error::Truncated { .. }) => continue,
                Err(other) => return Err(Error::Frame(other)),
            };
            if !response.answers(&cmd) {
                continue;
            }
            return match outcome(response.status, response.error) {
                Outcome::Ok => {
                    // the slot is ready for a new command again (CCID 1.1 §6.1.13)
                    self.in_flight.finish(self.slot);
                    Ok(())
                }
                Outcome::Failed(kind) => Err(Error::CommandFailed {
                    status: response.status,
                    error: response.error,
                    kind,
                }),
                Outcome::TimeExtension { .. } => continue,
                Outcome::RfuStatus => Err(Error::ReservedCommandStatus(response.status)),
            };
        }
        Err(Error::AbortNotAcknowledged)
    }
}

impl<U: UsbInterrupt> Reader<'_, U> {
    /// Reads one Interrupt-IN message into `buf` and parses it: `None` when nothing arrived.
    /// What a slot change means for the slot state is not tracked here. CCID 1.1 §3.1.2, §6.3.
    ///
    /// # Errors
    ///
    /// [`Error::TransportLength`] for an overlong count, [`Error::Frame`] for a message that does
    /// not parse; otherwise the backend's.
    pub fn read_interrupt<'i>(
        &mut self,
        buf: &'i mut [u8],
    ) -> Result<Option<Interrupt<'i>>, Error<U::Error>> {
        let Some(n) = self.usb.interrupt_in(buf).map_err(Error::Transport)? else {
            return Ok(None);
        };
        if n > buf.len() {
            return Err(Error::TransportLength {
                reported: n,
                capacity: buf.len(),
            });
        }
        Interrupt::parse(&buf[..n]).map(Some).map_err(Error::Frame)
    }

    /// Reads one Interrupt-IN message and folds it into [`Reader::slot_states`]: `None` when
    /// nothing arrived. A `NotifySlotChange` updates which slots hold a card; a `HardwareError`
    /// with the overcurrent bit marks its slot. A message that does not parse, or a `NotifySlotChange` with fewer
    /// bytes than the slot count needs, leaves the state unchanged. CCID 1.1 §3.1.2, §6.3.1, §6.3.2.
    ///
    /// # Errors
    ///
    /// As [`Reader::read_interrupt`].
    pub fn poll_slots(&mut self) -> Result<Option<SlotEvent>, Error<U::Error>> {
        // 1 byte of type and 2 bits for each of at most 256 slots (CCID 1.1 §6.3.1)
        let mut buf = [0u8; 65];
        let Some(message) = self.read_interrupt(&mut buf)? else {
            return Ok(None);
        };
        // bmSlotICCState is "2 bits * number of slots" rounded up to a byte (CCID 1.1 §6.3.1): a
        // shorter message would read the slots it lacks as empty and forget their cards
        if let Interrupt::NotifySlotChange(state) = &message {
            let needed = 1 + SlotChanges::byte_len_for_slots(usize::from(self.slots.slot_count()));
            let have = 1 + state.as_bytes().len();
            if have < needed {
                return Err(Error::Frame(crate::proto::Error::Truncated {
                    needed,
                    have,
                }));
            }
        }
        Ok(Some(self.slots.apply(&message)))
    }
}

impl<U: UsbControlIn> Reader<'_, U> {
    /// Reads the clock frequencies the reader can be set to, in kHz, with the class request
    /// `GET_CLOCK_FREQUENCIES` (CCID 1.1 §5.3.2). Returns how many entries were written to `out`.
    ///
    /// The request asks for `bNumClockSupported` double-words (`wLength` = that count times 4,
    /// `wValue` 0000h, `wIndex` the interface). Nothing is sent when the descriptor says 00h
    /// (the request need not be supported), when `out` has fewer entries than the descriptor
    /// announces, or when the scratch buffer cannot hold the data stage. Elements are decoded
    /// little endian (CCID 1.1 §1.3). A reader that sends fewer elements than announced yields
    /// fewer entries; that tolerance is this crate's.
    ///
    /// # Errors
    ///
    /// [`Error::ListNotAdvertised`], [`Error::ResponseTooLarge`] (`out` too short),
    /// [`Error::BufferTooSmall`] (scratch), [`Error::ListLength`] (not whole double-words),
    /// [`Error::TransportLength`], or [`Error::Transport`] (including a stalled request).
    pub fn clock_frequencies_khz(&mut self, out: &mut [u32]) -> Result<usize, Error<U::Error>> {
        self.read_list(
            GET_CLOCK_FREQUENCIES,
            usize::from(self.info.num_clocks_supported),
            out,
        )
    }

    /// Reads the data rates the reader can be set to, in bits per second, with the class request
    /// `GET_DATA_RATES` (CCID 1.1 §5.3.3). Same rules as
    /// [`clock_frequencies_khz`](Self::clock_frequencies_khz), with `bNumDataRatesSupported`.
    ///
    /// # Errors
    ///
    /// As [`clock_frequencies_khz`](Self::clock_frequencies_khz).
    pub fn data_rates_bps(&mut self, out: &mut [u32]) -> Result<usize, Error<U::Error>> {
        self.read_list(
            GET_DATA_RATES,
            usize::from(self.info.num_data_rates_supported),
            out,
        )
    }

    fn read_list(
        &mut self,
        request: u8,
        count: usize,
        out: &mut [u32],
    ) -> Result<usize, Error<U::Error>> {
        if count == 0 {
            return Err(Error::ListNotAdvertised);
        }
        let wanted = count * LIST_ELEMENT;
        if out.len() < count {
            return Err(Error::ResponseTooLarge {
                needed: wanted,
                capacity: out.len() * LIST_ELEMENT,
            });
        }
        if self.scratch.len() < wanted {
            return Err(Error::BufferTooSmall {
                needed: wanted,
                capacity: self.scratch.len(),
            });
        }
        // wLength is at most 255 * 4, so it fits 16 bits.
        let length = u16::try_from(wanted).unwrap_or(u16::MAX).to_le_bytes();
        let interface = u16::from(self.info.interface_number).to_le_bytes();
        let setup = [
            LIST_BM_REQUEST_TYPE,
            request,
            0,
            0,
            interface[0],
            interface[1],
            length[0],
            length[1],
        ];
        let buf = &mut self.scratch[..wanted];
        let got = self.usb.control_in(setup, buf).map_err(Error::Transport)?;
        if got > wanted {
            return Err(Error::TransportLength {
                reported: got,
                capacity: wanted,
            });
        }
        if got % LIST_ELEMENT != 0 {
            return Err(Error::ListLength { received: got });
        }
        let mut n = 0;
        for (slot, word) in out.iter_mut().zip(buf[..got].chunks_exact(LIST_ELEMENT)) {
            *slot = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::string::ToString;

    use super::*;
    use crate::ReaderInfo;

    /// A pipe that is never used.
    struct Nothing;

    impl UsbBulk for Nothing {
        type Error = core::convert::Infallible;

        fn bulk_out(&mut self, _data: &[u8]) -> Result<(), Self::Error> {
            Ok(())
        }

        fn bulk_in(&mut self, _buf: &mut [u8]) -> Result<usize, Self::Error> {
            Ok(0)
        }
    }

    fn info() -> ReaderInfo {
        // constructed: the 93 byte blob of usb-descriptors design 6.3
        let blob: [u8; 93] = [
            0x09, 0x02, 0x5D, 0x00, 0x01, 0x01, 0x00, 0xA0, 0x32, 0x09, 0x04, 0x00, 0x00, 0x03,
            0x0B, 0x00, 0x00, 0x04, 0x36, 0x21, 0x10, 0x01, 0x00, 0x07, 0x03, 0x00, 0x00, 0x00,
            0xFC, 0x0D, 0x00, 0x00, 0xF0, 0x37, 0x00, 0x00, 0x00, 0x80, 0x25, 0x00, 0x00, 0x00,
            0xC2, 0x01, 0x00, 0x00, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xBE, 0x00, 0x12, 0x00, 0x0F, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00,
            0x00, 0x01, 0x07, 0x05, 0x01, 0x02, 0x40, 0x00, 0x00, 0x07, 0x05, 0x82, 0x02, 0x40,
            0x00, 0x00, 0x07, 0x05, 0x83, 0x03, 0x08, 0x00, 0xFF,
        ];
        ReaderInfo::from_configuration(&blob).unwrap()
    }

    #[test]
    fn take_seq_counts_from_zero_and_wraps_at_256() {
        let mut scratch = [0u8; 16];
        let mut r = Reader::new(Nothing, info(), &mut scratch);
        assert_eq!(r.take_seq(), 0);
        assert_eq!(r.take_seq(), 1);
        for _ in 2..255 {
            r.take_seq();
        }
        assert_eq!(r.take_seq(), 255);
        assert_eq!(r.take_seq(), 0);
    }

    #[test]
    fn the_response_parser_is_limited_to_the_reader_message_size() {
        let mut scratch = [0u8; 16];
        let r = Reader::new(Nothing, info(), &mut scratch);
        assert_eq!(r.limits().max_message_len, 271);
    }

    #[test]
    fn errors_are_readable() {
        let e: Error<core::convert::Infallible> = Error::SeqMismatch {
            expected: 1,
            got: 2,
        };
        assert!(e.to_string().contains("bSeq 2"));
    }
}
