//! Direct-USB CCID transport: the CCID bulk protocol over a pipe the caller supplies.
//!
//! The crate runs the command and response protocol of the USB *Smart Card CCID Specification*
//! Rev 1.1 (cited `CCID 1.1 §x.y`) over a [`UsbBulk`] pipe and implements
//! [`apdu_exchange::Transmit`], so [`apdu_exchange::exchange`] can drive a CCID reader without
//! PC/SC. It does no I/O itself and does not allocate: the backend is a trait the caller
//! implements, and every buffer is supplied by the caller. `unsafe` is forbidden by the workspace
//! lint table.
//!
//! # Layout
//!
//! * [`proto`] is the message codec: it builds every Bulk-OUT message and parses what comes back.
//! * [`UsbBulk`] is the pipe (plus the optional [`UsbInterrupt`], [`UsbControl`] and
//!   [`UsbControlIn`]).
//! * [`ReaderInfo`] reads the configuration descriptor: the CCID interface, its endpoints, the
//!   exchange level, `dwMaxCCIDMessageLength`. [`SetupError`] says why a descriptor is refused.
//! * [`Reader`] owns the slot and the `bSeq` counter, sends `IccPowerOn`, `IccPowerOff`,
//!   `GetSlotStatus`, `XfrBlock`, `GetParameters`, `ResetParameters`, `SetParameters`, `Escape`
//!   `IccClock`, `T0APDU`, `Secure`, `Mechanical` and `SetDataRateAndClockFrequency`, checks every response and implements `Transmit`; with [`UsbControlIn`] it also reads the
//!   `GET_CLOCK_FREQUENCIES` and `GET_DATA_RATES` lists.
//!   [`Error`] says why a command failed.
//!
//! * [`parameters_from_atr`] and [`Reader::set_parameters_from_atr`] derive the T=0 / T=1 `SetParameters`
//!   structure from a parsed ATR and send it unless the reader negotiates by itself. Neither that
//!   nor the PPS names an `Fi`, `Di` the reader cannot run. Where the PPS is the host's, that method
//!   sends `Fd`, `Dd` to a card in negotiable mode and is not for after an agreed PPS.
//!
//! [`Reader`] exchanges APDUs at the short and extended APDU levels. A TPDU level reader
//! ([`ReaderInfo::from_tpdu_configuration`]) is driven for a T=0 card by [`T0Reader`], which maps
//! each APDU onto TPDUs with [`apdu_exchange::t0_driver`], and for a T=1 card by [`T1Reader`],
//! which runs the engine of [`apdu_exchange::t1`]; [`Reader::negotiate_pps`] performs the PPS
//! such a reader may leave to the host. Character level readers are not supported.
//!
//! [`Reader`] refuses ICCD devices with [`SetupError::IccdInterface`]; they have their own types
//! (USB-ICC ICCD Rev 1.0, cited `ICCD 1.0 §x`): [`IccdReader`] over the bulk pipes and
//! [`IccdControl`] over the default control pipe ([`UsbClassControl`], versions A and B).
#![no_std]

#[cfg(test)]
extern crate std;

mod atr_params;
mod bulk;
mod error;
mod iccd;
mod iccd_control;
mod info;
mod pps;
pub mod proto;
mod queue;
mod reader;
mod slots;
mod speed;
mod t0_reader;
mod t1_reader;

pub use atr_params::{AtrParametersError, FiDiChoice, parameters_from_atr, select_protocol};
pub use bulk::{
    UsbBulk, UsbClassControl, UsbClassInterrupt, UsbControl, UsbControlIn, UsbInterrupt,
};
pub use error::{Error, SetupError};
pub use iccd::{IccdPresence, IccdReader};
pub use iccd_control::{
    DEFAULT_MAX_POLLS, IccdControl, IccdControlInfo, IccdError, IccdSlotStatus, IccdVersion,
};
pub use info::{ApduLevel, EndpointInfo, ReaderInfo};
pub use pps::PpsOutcome;
pub use reader::{
    AtrParametersOutcome, Completed, DEFAULT_MAX_TIME_EXTENSIONS, DataRateAndClock, Reader,
    SlotReport,
};
pub use slots::{ChangedSlots, SlotEvent, SlotTracker};
pub use t0_reader::T0Reader;
pub use t1_reader::T1Reader;
