//! APDU framing for smart-card commands: no I/O, no dependencies, no allocation.
//!
//! Sources, cited in every item's documentation:
//!
//! * `SP 800-73-5 Part 2 §x` is NIST SP 800-73-5 Part 2 (July 2024), read from a local copy of the standard.
//! * `CCID 1.1 §x` is the USB *Smart Card CCID Specification* Rev 1.1, read from a local copy of the standard.
//! * `ISO/IEC 7816-4:2005 §x` and `ISO/IEC 7816-3:2006 §x` are read through the `primarysource`
//!   ISO collection. Later editions of 7816-4 exist and which is current is not recorded here; a rule
//!   whose answer may differ in a later edition says so.
//!
//! # Layout
//!
//! * [`Command`] is a command APDU: it encodes into a caller-supplied buffer in the short or the
//!   extended [`Form`] and parses back with the ISO length-decoding rule.
//! * [`Response`] splits a response APDU into data and a [`StatusWord`].
//! * [`StatusWord`] and [`StatusClass`] give the generic ISO classification of SW1 SW2. No PIV
//!   meaning lives here.
//! * [`set_chaining`], [`clear_chaining`], [`is_chaining`] and [`Fragmenter`] implement command
//!   chaining on the CLA byte.
//! * [`CardChannels`] is the card side of logical channels: the open channels, what each keeps and
//!   MANAGE CHANNEL.
//! * [`get_response`] and [`get_response_for`] build the GET RESPONSE command, [`reissue_with_exact_le`]
//!   the command repeated after `6Cxx`, and [`envelope`] and [`EnvelopeSplitter`] the ENVELOPE command.
//! * [`ManageChannel`] builds MANAGE CHANNEL (open and close) and [`assigned_channel`] reads the number a card
//!   assigns.
//! * [`Class`] reads a class byte (chaining, secure messaging, logical channel) and
//!   [`try_set_chaining`] and [`try_clear_chaining`] edit the chaining bit only where it is one.
//! * [`t1`] is the T=1 block framing of ISO/IEC 7816-3:2006 §11: [`t1::Block`], the classified
//!   protocol control byte [`t1::Pcb`], the LRC, and the protocol parameters [`t1::Params`] read from
//!   an [`Atr`]. It is bytes in and bytes out; the state machine is in `apdu-exchange`.
//! * [`Instruction`] and [`ins_kind`] name the interindustry commands of ISO/IEC 7816-4:2005 Table 4, and
//!   [`StatusWord::specific`] names the rows of Table 6 ([`Specific`]).
//! * [`Historical`] reads the structure of the historical bytes of an [`Atr`] (ISO/IEC 7816-4:2005 §8.1.1).
//! * [`FileControlParameters`] reads tag `82` (file descriptor and data coding byte) and tag `8A` (life cycle) of a
//!   file's control parameters, [`InitialAccess`] the initial access data of §8.1.2, [`EfAtr`] the content of
//!   EF.ATR, and [`tlv_objects`] the BER-TLV they are written in.
//! * [`EfDir`] reads the application templates of EF.DIR, [`read_dir_atr`], [`select_by_df_name`] and [`select_path`]
//!   build the commands that read it and select an application.
//! * [`Atr`] parses the structure of an Answer-to-Reset (ISO/IEC 7816-3:2006 §8): interface bytes, offered
//!   protocols, historical bytes and the check byte; [`AtrSpec`] writes one for a card.
//!
//! ```
//! use apdu_core::{Command, Form, Fragmenter};
//!
//! let data = [0u8; 300];
//! let cmd = Command::new(0x00, 0x87, 0x07, 0x9A).with_data(&data).with_le(256);
//! let mut out = [0u8; 300];
//! let mut sizes = [0usize; 2];
//! for (i, part) in Fragmenter::new(cmd).enumerate() {
//!     sizes[i] = part.encode_into(Form::Short, &mut out).unwrap();
//! }
//! // CLA 10 + 255 data, then CLA 00 + 45 data + Le 00
//! assert_eq!(sizes, [5 + 255, 5 + 45 + 1]);
//! ```
//!
//! The crate does not transmit anything and does not follow `61xx` or `6Cxx`: acting on a status
//! word is the job of the exchange layer above.

#![no_std]

mod atr;
mod atr_write;
mod chain;
mod channel;
mod channel_card;
mod class;
mod command;
mod dir;
mod ef_atr;
mod envelope;
mod error;
mod fcp;
mod get_response;
mod historical;
mod initial;
mod ins;
mod pps;
mod response;
mod specific;
mod status;
pub mod t1;
mod tlv;

pub use atr::{
    Atr, AtrError, CLOCK_ACTIVATION_MAX_HZ, CLOCK_MIN_HZ, Classes, ClockCycles, ClockError,
    ClockPhase, ClockStop, Di, Fi, FiDi, FiDiError, Group, MAX_ATR_LEN, ProtocolSet, SpecificMode,
    SpuUse, StartingParameters, TS_DIRECT, TS_INVERSE, TimingError,
};
pub use atr_write::{AtrGroup, AtrSpec, AtrWriteError};
pub use chain::{
    CHAINING_BIT, DEFAULT_CHUNK_LEN, Fragmenter, MAX_CHUNK_LEN, clear_chaining, is_chaining,
    set_chaining,
};
pub use channel::{
    ChannelError, MANAGE_CHANNEL_INS, MAX_CHANNEL, ManageChannel, assigned_channel, is_completed,
};
pub use channel_card::{CardChannels, ChannelAnswer, channel_capability_bits, on_basic_channel};
pub use class::{Class, SecureMessaging, ins_is_valid, try_clear_chaining, try_set_chaining};
pub use command::{
    Command, EXTENDED_MAX_LC, EXTENDED_MAX_LE, Form, HEADER_LEN, SHORT_MAX_LC, SHORT_MAX_LE,
};
pub use dir::{
    AppSelection, ApplicationTemplate, DirEntry, DirError, EfDir, PathError, PathSelects,
    PathTarget, SelectionError, TAG_APPLICATION_IDENTIFIER, TAG_APPLICATION_LABEL,
    TAG_APPLICATION_TEMPLATE, TAG_COMMAND_APDU, TAG_FILE_REFERENCE, TAG_URL, read_dir_atr,
    select_by_df_name, select_path,
};
pub use ef_atr::{EF_ATR_PATH, EF_DIR_PATH, EF_DIR_SHORT_ID, EfAtr};
pub use envelope::{
    ENVELOPE_INS_APDU, ENVELOPE_INS_BER_TLV, EnvelopeKind, EnvelopeSplitter, MAX_SEGMENT_LEN,
    envelope,
};
pub use error::Error;
pub use fcp::{
    EfCategory, EfStructure, FcpError, FileControlParameters, FileDescriptor, FileDescriptorByte,
    FileType, LifeCycle, TAG_FCP_TEMPLATE, TAG_FILE_DESCRIPTOR, TAG_LIFE_CYCLE_STATUS,
};
pub use get_response::{GET_RESPONSE_INS, get_response, get_response_for, reissue_with_exact_le};
pub use historical::{
    CapabilityTables, CardCapabilities, CardServiceData, Category, ChannelAssignment,
    ChannelSupport, CompactObject, CountryIndicator, DataCodingByte, DirAtrAccess, Historical,
    HistoricalError, MaxChannels, ObjectKind, SelectionMethods, StatedCapabilities,
    StatusIndicator, WriteBehaviour,
};
pub use initial::{InitialAccess, InitialAccessError};
pub use ins::{DefinedIn, InsKind, Instruction, ins_data_is_ber_tlv, ins_kind};
pub use pps::{ExchangeError, MAX_PPS_LEN, Negotiated, PPSS, Pps, PpsError};
pub use response::Response;
pub use specific::Specific;
pub use status::{StatusClass, StatusWord, Validity};
pub use tlv::{Tlv, TlvError, TlvObjects, tlv_objects};
