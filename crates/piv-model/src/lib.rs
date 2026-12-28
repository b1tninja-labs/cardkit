//! The PIV data model: constants, enums and lookup functions for NIST SP 800-73-5 Parts 1 and 2 and
//! SP 800-78-5.
//!
//! No I/O, no allocation, no general TLV codec (only the four templates a host reads and writes:
//! [`ApplicationProperties`], [`DynamicAuthentication`], [`ControlReference`] and [`PublicKey`]), and of secure messaging (`secure_messaging`) only the constants, not the protocol; from Part 3 only the names of the client API (`client`). Sources are cited
//! in the form `SP 800-73-5 Part 1 §4.2, Table 3`; "Part 1" and "Part 2" are the July 2024 final texts and
//! "SP 800-78-5" is the July 2024 final text of that document.
//!
//! Where a table in the extracted standards is ambiguous the crate leaves the cell out or marks it; see
//! `README.md`.
//!
//! # Example
//!
//! ```
//! use piv_model::{DataObject, KeyRef, StatusKind, StatusWord};
//!
//! // The CHUID is object tag 5FC102 (SP 800-73-5 Part 1 §3.1.2, Table 3), and the tag maps back.
//! let tag = DataObject::Chuid.tag();
//! assert_eq!(tag.as_bytes(), [0x5F, 0xC1, 0x02]);
//! assert_eq!(DataObject::from_tag(tag.as_bytes()), Some(DataObject::Chuid));
//!
//! // The PIV Authentication certificate belongs to key reference 9A.
//! assert_eq!(DataObject::PivAuthCert.certificate_slot(), Some(KeyRef::PIV_AUTH));
//!
//! // `63 C2` is "verification failed, two retries left" (Part 1 §5.6, Table 7).
//! let sw = StatusWord::from_bytes(0x63, 0xC2);
//! assert_eq!(sw.retries_left(), Some(2));
//! assert_eq!(sw.kind(), StatusKind::RetriesLeft(2));
//! ```

#![no_std]

mod access;
mod algorithm;
mod apt;
mod authenticate;
mod certinfo;
mod client;
mod command;
mod container;
mod control_reference;
mod ident;
mod keyref;
mod object;
mod pin;
mod public_key;
mod status;
mod tlv;

pub mod header;
pub mod secure_messaging;
pub mod tag;

pub use access::{Access, ReadAccess};
pub use algorithm::{AlgorithmId, Era, Family, KeyRow, MechanismId};
pub use apt::{Algorithms, ApplicationProperties};
pub use authenticate::DynamicAuthentication;
pub use certinfo::{CertInfo, CertInfoError};
pub use client::{
    AUTHENTICATOR_KEY_REFERENCE_TAG, AUTHENTICATOR_REFERENCE_DATA_TAG, AUTHENTICATOR_TEMPLATE_TAG,
    CONNECTION_DESCRIPTION_MIN_BUFFER, CONNECTION_DESCRIPTION_TAG, ClientFunction, ClientGroup,
    ConnectionElement, GET_DATA_EMPTY_OBJECT, LOG_IN_WITHOUT_SM, ReturnCode,
    VERSION_STRINGS_800_73_5, crypt_return_for_key,
};
pub use command::{Command, ContactlessUse};
pub use container::{Element, ElementType, MaxBytesNote};
pub use control_reference::ControlReference;
pub use ident::{
    DATA_MODEL_NUMBER, DATA_MODEL_VERSION, DISCOVERY_AID_LEN, EMPTY_DATA_OBJECT, PIV_AID,
    PIV_AID_TRUNCATED, PIV_RID,
};
pub use keyref::{AuthKind, AuthRef, KeyKind, KeyRef, RetryLimit, Unblocks};
pub use object::{
    DATA_OBJECT_COUNT, DataObject, ObjectTag, Requirement, ResponseWrapper, RetiredSlot,
};
pub use pin::{
    PAIRING_CODE_LEN, PIN_MAX_LEN, PIN_MIN_LEN, PIN_PAD_BYTE, PUK_LEN, PinError, PinUsagePolicy,
    PolicyError, pad_pin,
};
pub use public_key::{PublicKey, rsa_exponent_in_range};
pub use status::{SECURE_MESSAGING_STATUS, StatusKind, StatusPattern, StatusWord};
pub use tlv::{BuildError, TemplateError};
