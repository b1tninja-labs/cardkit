//! USB CCID 1.1 message codec.
//!
//! A pure codec for the messages of the *Smart Card CCID Specification*, revision 1.1
//! (22 April 2005), cited throughout as `CCID 1.1 §x.y`. It performs no I/O, takes no
//! dependencies and does not allocate: parsing borrows from the input slice and encoding
//! writes into a caller-supplied `&mut [u8]`, returning the number of bytes written.
//!
//! # Layout
//!
//! * [`Command`] is a Bulk-OUT message (`PC_to_RDR_*`), CCID 1.1 §6.1.
//! * [`Response`] is a Bulk-IN message (`RDR_to_PC_*`), CCID 1.1 §6.2.
//! * [`Interrupt`] is an Interrupt-IN message, CCID 1.1 §6.3. It has no 10 byte header.
//! * [`SlotStatus`] and [`SlotError`] are the `bStatus` and `bError` bytes, CCID 1.1 §6.2.6.
//! * [`ProtocolParameters`] holds the T=0 (5 byte) and T=1 (7 byte) protocol data
//!   structures, CCID 1.1 §6.1.7.
//! * [`SlotState`] tracks one slot and applies the device-side rules of CCID 1.1 §3.1.3 and
//!   §6.1.1; it is optional and no parser calls it.
//! * [`PinOperation`] is the typed view of the `abData` of `PC_to_RDR_Secure`,
//!   CCID 1.1 §6.1.11.1.
//!
//! All multi-byte fields are little endian (CCID 1.1 §1.3).
//!
//! The codec is level agnostic: whether `wLevelParameter` and `bChainParameter` mean
//! "expected size" or "chain position" depends on `dwFeatures` in the class descriptor,
//! which a codec cannot know, so they are carried raw. Parsing also enforces no device-side
//! rule; [`check_pin_apdu_ins`] and [`SlotState`] are there for a caller that wants them.

#![no_std]

#[cfg(test)]
extern crate std;

mod abort;
mod command;
mod error;
mod header;
mod interrupt;
mod params;
mod pin;
mod response;
mod slot;
mod status;

pub use abort::{
    ABORT_B_REQUEST, ABORT_BM_REQUEST_TYPE, abort_request_setup, abort_request_wvalue,
};
pub use command::{
    ClockCommand, Command, CommandBody, MechanicalFunction, PowerSelect, T0ApduChanges,
};
pub use error::{Error, LengthRule};
pub use header::{HEADER_LEN, Header, Limits, Seq, Slot, bulk_frame_len, message_type};
pub use interrupt::{HardwareErrorCode, Interrupt, SlotChanges};
pub use params::{ClockStop, ProtocolParameters, T0Parameters, T1Parameters};
pub use pin::{
    ConfirmPin, EntryValidation, INS_CHANGE_UNBLOCK, INS_VERIFY, ModifyTail, PinApduError,
    PinBlock, PinDigitLimits, PinFormat, PinFormatType, PinLengthFormat, PinModify, PinOperation,
    PinVerify, check_pin_apdu_ins, pin_digit_limits, pin_operation,
};
pub use response::{ClockStatus, Response, ResponseBody};
pub use slot::{RuleViolation, SlotState};
pub use status::{
    CommandStatus, ErrorKind, IccStatus, Outcome, SLOT_DOES_NOT_EXIST_INDEX, SlotError, SlotStatus,
    outcome,
};
