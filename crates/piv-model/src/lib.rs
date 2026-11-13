//! The PIV data model: constants, enums and lookup functions for NIST SP 800-73-5 Parts 1 and 2 and
//! SP 800-78-5.
//!
//! No I/O, no allocation, no TLV codec, no secure messaging and nothing from Part 3. Sources are cited
//! in the form `SP 800-73-5 Part 1 §4.2, Table 3`; "Part 1" and "Part 2" are the July 2024 final texts and
//! "SP 800-78-5" is the July 2024 final text of that document.
//!
//! Where a table in the extracted standards is ambiguous (the retry cells of Part 1 Table 4, the container
//! capacities of Part 1 Table 8) the crate leaves it out; see `README.md`.

#![no_std]

mod access;
mod algorithm;
mod certinfo;
mod command;
mod ident;
mod keyref;
mod object;
mod pin;
mod status;

pub mod header;
pub mod tag;

pub use access::{Access, ReadAccess};
pub use algorithm::{AlgorithmId, Era, Family, KeyRow, MechanismId};
pub use certinfo::{CertInfo, CertInfoError};
pub use command::Command;
pub use ident::{
    DATA_MODEL_NUMBER, DATA_MODEL_VERSION, DISCOVERY_AID_LEN, EMPTY_DATA_OBJECT, PIV_AID,
    PIV_AID_TRUNCATED, PIV_RID,
};
pub use keyref::{AuthKind, AuthRef, KeyKind, KeyRef};
pub use object::{
    DATA_OBJECT_COUNT, DataObject, ObjectTag, Requirement, ResponseWrapper, RetiredSlot,
};
pub use pin::{
    PAIRING_CODE_LEN, PIN_MAX_LEN, PIN_MIN_LEN, PIN_PAD_BYTE, PUK_LEN, PinError, PinUsagePolicy,
    PolicyError, pad_pin,
};
pub use status::{SECURE_MESSAGING_STATUS, StatusKind, StatusPattern, StatusWord};
