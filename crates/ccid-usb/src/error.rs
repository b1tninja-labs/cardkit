//! The two error types: one for reading a descriptor, one for talking to the reader.

use core::fmt;

use crate::proto::{ErrorKind, ProtocolParameters, SlotError, SlotStatus};
use usb_descriptors::{CcidViolation, ExchangeLevel, SmartCardKind};

/// Why a configuration descriptor does not describe a reader this crate can drive.
///
/// Source: CCID 1.1 §4.3 (interface), §5.1 (class descriptor), §5.2 (endpoints); ICCD 1.0 §4.3 for
/// the interfaces this crate refuses. Every variant is a distinct condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetupError {
    /// The configuration blob could not be framed (a `usb-descriptors` error).
    Descriptor(usb_descriptors::Error),
    /// No interface of class 0Bh that is CCID. CCID 1.1 §4.3.
    NoCcidInterface,
    /// The smart card interface is ICCD, not CCID. This crate speaks CCID; the carried kind says
    /// which ICCD variant was found. ICCD 1.0 §4.3.
    IccdInterface(SmartCardKind),
    /// No ICCD interface of the kind the ICCD constructor was asked for. ICCD 1.0 §4.3.
    NoIccdInterface,
    /// The CCID interface has no Smart Card class descriptor (type 21h). CCID 1.1 §5.1.
    NoClassDescriptor,
    /// `bNumEndpoints` is neither 2 nor 3. CCID 1.1 §4.3.
    EndpointCount(u8),
    /// No Bulk-OUT endpoint. CCID 1.1 §5.2, §5.2.1.
    MissingBulkOut,
    /// No Bulk-IN endpoint. CCID 1.1 §5.2, §5.2.2.
    MissingBulkIn,
    /// The class descriptor breaks a rule of CCID 1.1; the first finding of
    /// `CcidDescriptor::validate` is carried. Only reported by the strict parse.
    InvalidDescriptor(CcidViolation),
    /// The reader is not at the exchange level the constructor reads: the APDU levels, or with
    /// `ReaderInfo::from_tpdu_configuration` the TPDU level. Character level readers are not
    /// supported. CCID 1.1 §5.1 (`dwFeatures`).
    UnsupportedExchangeLevel(ExchangeLevel),
    /// [`T1Reader`](crate::T1Reader) was given a reader that is not at the TPDU level.
    /// CCID 1.1 §5.1.
    NotTpduLevel,
    /// The TPDU level reader does not list T=1 in `dwProtocols`. CCID 1.1 §5.1.
    T1NotSupported,
    /// The TPDU level reader does not list T=0 in `dwProtocols`. CCID 1.1 §5.1.
    T0NotSupported,
    /// The T=1 parameters are not ones the engine takes. ISO/IEC 7816-3:2006 §11.4.
    T1(apdu_exchange::t1::T1Error),
    /// One message (the reader's size or the scratch buffer, less the header) cannot hold a
    /// block of the initial IFSD of 32 (T=1, ISO/IEC 7816-3:2006 §11.4.2) or a 260 byte TPDU
    /// (T=0). CCID 1.1 §6.1.4.
    BlockTooSmall {
        /// Bytes of block one message holds.
        room: usize,
    },
    /// `dwMaxCCIDMessageLength` leaves no room for any data after the 10 byte header.
    /// CCID 1.1 §5.1, §6.1.4.
    MaxMessageLengthTooSmall(u32),
    /// The slot number is above `bMaxSlotIndex`. CCID 1.1 §5.1.
    SlotOutOfRange {
        /// The slot asked for.
        slot: u8,
        /// `bMaxSlotIndex`.
        max_slot_index: u8,
    },
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Descriptor(e) => write!(f, "descriptor framing: {e}"),
            Self::NoCcidInterface => f.write_str("no CCID interface in the configuration"),
            Self::IccdInterface(k) => write!(f, "the interface is ICCD ({k:?}), not CCID"),
            Self::NoIccdInterface => f.write_str("no ICCD interface of the wanted kind"),
            Self::NoClassDescriptor => f.write_str("the CCID interface has no class descriptor"),
            Self::EndpointCount(n) => write!(f, "bNumEndpoints is {n}, CCID needs 2 or 3"),
            Self::MissingBulkOut => f.write_str("no Bulk-OUT endpoint"),
            Self::MissingBulkIn => f.write_str("no Bulk-IN endpoint"),
            Self::InvalidDescriptor(v) => write!(f, "class descriptor violates CCID 1.1: {v:?}"),
            Self::UnsupportedExchangeLevel(l) => {
                write!(f, "exchange level {l:?} needs a TPDU or character engine")
            }
            Self::NotTpduLevel => f.write_str("not a TPDU level reader"),
            Self::T1NotSupported => f.write_str("the reader does not list T=1"),
            Self::T0NotSupported => f.write_str("the reader does not list T=0"),
            Self::T1(e) => write!(f, "T=1 parameters: {e}"),
            Self::BlockTooSmall { room } => {
                write!(f, "a message holds {room} bytes, too few for a TPDU")
            }
            Self::MaxMessageLengthTooSmall(n) => {
                write!(f, "dwMaxCCIDMessageLength {n} leaves no room for data")
            }
            Self::SlotOutOfRange {
                slot,
                max_slot_index,
            } => write!(f, "slot {slot} is above bMaxSlotIndex {max_slot_index}"),
        }
    }
}

impl core::error::Error for SetupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Descriptor(e) => Some(e),
            Self::T1(e) => Some(e),
            _ => None,
        }
    }
}

/// Why a command to the reader failed. `E` is the backend's own error type.
///
/// A card status word other than `9000` is NOT an error here: it is part of the response APDU.
/// Every variant is a distinct condition; none is a catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error<E> {
    /// The backend failed; its error is carried through unchanged.
    Transport(E),
    /// The backend reported more bytes than the buffer it was given.
    TransportLength {
        /// The count it returned.
        reported: usize,
        /// The length of the buffer.
        capacity: usize,
    },
    /// Two zero-length Bulk-IN transfers in a row where a message was due. CCID 1.1 §3.1.3.
    ZeroLengthTransfer,
    /// The Bulk-IN transfer ended before `10 + dwLength` bytes: an "interrupted" partial response,
    /// which the host must read as a failed command with `CMD_ABORTED`. CCID 1.1 §6.2.7.
    Interrupted {
        /// Bytes the message needed (10 when not even the header arrived).
        needed: usize,
        /// Bytes that arrived.
        have: usize,
    },
    /// The Bulk-IN message is not a well formed CCID message (a [`crate::proto`] parse error other
    /// than truncation). CCID 1.1 §6.2.
    Frame(crate::proto::Error),
    /// A command could not be encoded (a [`crate::proto`] encode error).
    Encode(crate::proto::Error),
    /// The scratch buffer is too small for the message that has to go through it.
    BufferTooSmall {
        /// Bytes the message needs.
        needed: usize,
        /// Length of the scratch buffer.
        capacity: usize,
    },
    /// The response echoes another `bSlot` than the command. CCID 1.1 §6.2.1: "same as Bulk-OUT
    /// message".
    SlotMismatch {
        /// The slot of the command.
        expected: u8,
        /// The slot in the response.
        got: u8,
    },
    /// The response echoes another `bSeq` than the command. CCID 1.1 §3.1.3, §6.2.1.
    SeqMismatch {
        /// The sequence number of the command.
        expected: u8,
        /// The sequence number in the response.
        got: u8,
    },
    /// The response is not of the type Table 6.1-1 assigns to the command.
    UnexpectedMessage {
        /// The `bMessageType` that was due.
        expected: u8,
        /// The `bMessageType` that arrived.
        got: u8,
    },
    /// `bmCommandStatus` was 1, failed. `error` is the raw `bError` byte, `kind` its reading
    /// from CCID 1.1 Table 6.2-2, `status` the raw `bStatus`. CCID 1.1 §6.2.6.
    CommandFailed {
        /// `bStatus`.
        status: SlotStatus,
        /// `bError`, the slot error code, kept raw.
        error: SlotError,
        /// `bError` read as a Table 6.2-2 code.
        kind: ErrorKind,
    },
    /// `SetParameters` was refused (`bmCommandStatus` 1) and the reader reported the settings it
    /// kept in the same `RDR_to_PC_Parameters` message. `error` is the message offset of the
    /// first parameter in error. CCID 1.1 §6.2.3.
    ParametersRefused {
        /// `bStatus`.
        status: SlotStatus,
        /// `bError`, kept raw.
        error: SlotError,
        /// `bError` read as a Table 6.2-2 code.
        kind: ErrorKind,
        /// The unchanged settings the reader reported.
        current: ProtocolParameters,
    },
    /// `bmCommandStatus` was 3, a reserved value. CCID 1.1 §6.2.6.
    ReservedCommandStatus(SlotStatus),
    /// The reader asked for more time more often than the bound allows. CCID 1.1 §6.2.6; the bound
    /// is this crate's.
    TimeExtensionLimit {
        /// The bound that was exceeded.
        limit: u32,
    },
    /// The command APDU is larger than the reader accepts at its exchange level.
    /// CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`), §6.1.4.
    CommandTooLarge {
        /// Bytes the command has.
        needed: usize,
        /// The most the reader takes in one command.
        max: usize,
    },
    /// The response data does not fit the caller's buffer.
    ResponseTooLarge {
        /// Bytes the response has (so far).
        needed: usize,
        /// Length of the caller's buffer.
        capacity: usize,
    },
    /// `bChainParameter` is not what this point of an extended APDU exchange allows.
    /// CCID 1.1 §6.2.1.
    UnexpectedChain {
        /// The `bChainParameter` that arrived.
        chain: u8,
    },
    /// A response block that continues the APDU carried no data, so it could never end.
    /// CCID 1.1 §6.2.1.
    EmptyChainBlock,
    /// After a control ABORT and a Bulk-OUT Abort, no `RDR_to_PC_SlotStatus` with the Abort's
    /// `bSeq` arrived within the bound. CCID 1.1 §5.3.1.
    AbortNotAcknowledged,
    /// The descriptor says the reader lists no clock frequencies (`bNumClockSupported` 00h) or no
    /// data rates (`bNumDataRatesSupported` 00h), so the request is not sent: CCID 1.1 §5.3.2,
    /// §5.3.3 ("does not have to support this request").
    ListNotAdvertised,
    /// The data stage of `GET_CLOCK_FREQUENCIES` or `GET_DATA_RATES` is not a whole number of
    /// double-words. CCID 1.1 §5.3.2, §5.3.3 ("an array of double-words").
    ListLength {
        /// The bytes that arrived.
        received: usize,
    },
    /// `PowerOn` succeeded but the bytes the reader returned are not an Answer-to-Reset that
    /// `apdu_core::Atr` accepts. The card is powered; the bytes are the first `len` of the
    /// caller's buffer. ISO/IEC 7816-3:2006 §8.
    AtrNotParsed {
        /// Why the structure was refused.
        error: apdu_core::AtrError,
        /// How many ATR bytes the reader delivered into the caller's buffer.
        len: usize,
    },
    /// The ATR does not give the `SetParameters` structure: nothing was sent.
    /// CCID 1.1 §6.1.7; ISO/IEC 7816-3:2006 §8.3, §10.2, §11.4.
    AtrParameters(crate::AtrParametersError),
    /// The slot is above `bMaxSlotIndex`. CCID 1.1 §5.1.
    SlotOutOfRange {
        /// The slot asked for.
        slot: u8,
        /// `bMaxSlotIndex`.
        max_slot_index: u8,
    },
    /// A command is already in flight on this slot, and a slot takes one command at a time.
    /// CCID 1.1 §3.1.3.
    SlotBusy {
        /// The slot.
        slot: u8,
    },
    /// `bMaxCCIDBusySlots` commands are already in flight; the host must not exceed it.
    /// CCID 1.1 §3.1.3.
    TooManyBusySlots {
        /// `bMaxCCIDBusySlots`.
        max: u8,
    },
    /// A queued command is in flight, so a command that waits for its own answer cannot be
    /// sent: the next Bulk-IN message could belong to the queued one. Collect it with
    /// `poll_response` first (or abort it). CCID 1.1 §3.1.3.
    CommandsPending {
        /// How many slots have a command in flight.
        count: usize,
    },
    /// `poll_response` was called with no command in flight.
    NothingPending,
    /// An APDU was given to [`Reader`](crate::Reader) for a TPDU level reader; wrap it in a
    /// [`T0Reader`](crate::T0Reader) or a [`T1Reader`](crate::T1Reader). CCID 1.1 §3.2.1.
    TpduLevel,
    /// The bytes given to [`T0Reader`](crate::T0Reader) are not a command APDU.
    /// ISO/IEC 7816-4:2005 §5.1.
    CommandApdu(apdu_core::Error),
    /// The T=0 mapping failed. ISO/IEC 7816-3:2006 §12.2.
    T0(apdu_exchange::t0_driver::DriverError),
    /// The `DataBlock` answering a T=0 TPDU is not data (no more than the TPDU asks for) and
    /// `SW1 SW2`. CCID 1.1 §3.2.1.
    T0Response {
        /// Bytes of `abData`.
        len: usize,
    },
    /// The PPS exchange failed; the card is to be deactivated. ISO/IEC 7816-3:2006 §9.1.
    Pps(apdu_exchange::pps::PpsFailure),
    /// [`T1Reader::secure`](crate::T1Reader::secure) does not take this operation: only 00h, and
    /// 01h with a tail this crate can read. CCID 1.1 §6.1.11.1.
    PinOperationUnsupported {
        /// `bPINOperation`.
        operation: u8,
    },
    /// The T=1 exchange failed. ISO/IEC 7816-3:2006 §11.6.
    T1(apdu_exchange::t1::T1Error),
    /// T=1 recovery is exhausted: the card needs a warm reset or deactivation, and a new
    /// [`T1Reader`](crate::T1Reader). ISO/IEC 7816-3:2006 §11.6.3.1.
    WarmResetRequired,
    /// A Bulk-IN message arrived for a slot with no command in flight. CCID 1.1 §3.1.3, §6.2.1.
    NotPending {
        /// The `bSlot` of the message.
        slot: u8,
    },
}

impl<E> Error<E> {
    /// `Display` of the failures of the card, the ATR and the TPDU level.
    fn fmt_card(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AtrNotParsed { error, len } => {
                write!(f, "the {len} byte ATR does not parse: {error}")
            }
            Self::AtrParameters(e) => write!(f, "no SetParameters from the ATR: {e}"),
            Self::CommandApdu(e) => write!(f, "not a command APDU: {e}"),
            Self::T0(e) => write!(f, "T=0: {e}"),
            Self::T0Response { len } => {
                write!(f, "{len} bytes do not answer the T=0 TPDU")
            }
            Self::Pps(why) => write!(f, "PPS failed: {why:?}"),
            Self::PinOperationUnsupported { operation } => {
                write!(
                    f,
                    "bPINOperation {operation:#04x} is not one secure() takes"
                )
            }
            Self::T1(e) => write!(f, "T=1: {e}"),
            // the caller passes no other variant
            _ => Ok(()),
        }
    }
}

impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::TransportLength { reported, capacity } => write!(
                f,
                "transport reported {reported} bytes into a {capacity}-byte buffer"
            ),
            Self::ZeroLengthTransfer => f.write_str("two zero-length Bulk-IN transfers in a row"),
            Self::Interrupted { needed, have } => write!(
                f,
                "interrupted response: {have} of {needed} bytes (CMD_ABORTED)"
            ),
            Self::Frame(e) => write!(f, "malformed Bulk-IN message: {e}"),
            Self::Encode(e) => write!(f, "cannot encode the command: {e}"),
            Self::BufferTooSmall { needed, capacity } => {
                write!(f, "scratch buffer of {capacity} bytes, need {needed}")
            }
            Self::SlotMismatch { expected, got } => {
                write!(f, "response for bSlot {got}, expected {expected}")
            }
            Self::SeqMismatch { expected, got } => {
                write!(f, "response for bSeq {got}, expected {expected}")
            }
            Self::UnexpectedMessage { expected, got } => write!(
                f,
                "bMessageType {got:#04x} answers the command, expected {expected:#04x}"
            ),
            Self::CommandFailed {
                status,
                error,
                kind,
            } => write!(
                f,
                "command failed: bStatus {:#04x}, bError {:#04x} ({kind:?})",
                status.0, error.0
            ),
            Self::ParametersRefused {
                status,
                error,
                kind,
                ..
            } => write!(
                f,
                "SetParameters refused: bStatus {:#04x}, bError {:#04x} ({kind:?}); settings unchanged",
                status.0, error.0
            ),
            Self::ReservedCommandStatus(s) => {
                write!(f, "reserved bmCommandStatus in bStatus {:#04x}", s.0)
            }
            Self::TimeExtensionLimit { limit } => {
                write!(f, "more than {limit} time extensions requested")
            }
            Self::CommandTooLarge { needed, max } => {
                write!(f, "command of {needed} bytes exceeds the reader's {max}")
            }
            Self::ResponseTooLarge { needed, capacity } => {
                write!(
                    f,
                    "response of {needed} bytes into a {capacity}-byte buffer"
                )
            }
            Self::UnexpectedChain { chain } => {
                write!(f, "unexpected bChainParameter {chain:#04x}")
            }
            Self::EmptyChainBlock => f.write_str("a continuing response block carried no data"),
            Self::AbortNotAcknowledged => f.write_str("the Abort was not acknowledged"),
            Self::ListNotAdvertised => {
                f.write_str("the descriptor advertises no such list (count 00h)")
            }
            Self::ListLength { received } => {
                write!(f, "list of {received} bytes is not whole double-words")
            }
            Self::SlotOutOfRange {
                slot,
                max_slot_index,
            } => write!(f, "slot {slot} is above bMaxSlotIndex {max_slot_index}"),
            Self::SlotBusy { slot } => write!(f, "slot {slot} already has a command in flight"),
            Self::TooManyBusySlots { max } => {
                write!(f, "bMaxCCIDBusySlots is {max}, all of them are busy")
            }
            Self::CommandsPending { count } => {
                write!(f, "{count} queued command(s) in flight; collect them first")
            }
            Self::NothingPending => f.write_str("no command in flight"),
            Self::TpduLevel => f.write_str("a TPDU level reader takes blocks, not APDUs"),
            Self::AtrNotParsed { .. }
            | Self::AtrParameters(_)
            | Self::CommandApdu(_)
            | Self::T0(_)
            | Self::T0Response { .. }
            | Self::Pps(_)
            | Self::PinOperationUnsupported { .. }
            | Self::T1(_) => self.fmt_card(f),
            Self::WarmResetRequired => f.write_str("the card needs a warm reset"),
            Self::NotPending { slot } => {
                write!(
                    f,
                    "a message for slot {slot}, which has no command in flight"
                )
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Frame(e) | Self::Encode(e) => Some(e),
            Self::T1(e) => Some(e),
            Self::T0(e) => Some(e),
            Self::CommandApdu(e) => Some(e),
            Self::AtrNotParsed { error, .. } => Some(error),
            Self::AtrParameters(e) => Some(e),
            _ => None,
        }
    }
}
