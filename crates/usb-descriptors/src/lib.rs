//! Zero-copy parser for USB standard descriptors and the CCID/ICCD Smart Card class
//! descriptor.
//!
//! The crate borrows from the input slice, allocates nothing (unless the non-default `alloc`
//! feature is on, which adds only `ConfigurationBuilder::build_vec`), has no dependencies and
//! does no I/O. Multi-byte fields are little-endian (USB 2.0 §8.1). `bLength` is authoritative: the
//! next descriptor is located by it, a `bLength` smaller than the defined size is rejected and
//! a larger one is tolerated (USB 2.0 §9.5).
//!
//! Layers: [`RawDescriptors`] walks any blob; the typed views ([`DeviceDescriptor`],
//! [`EndpointDescriptor`], [`CcidDescriptor`], ...) interpret one descriptor;
//! [`Configuration`] walks a whole configuration in context, grouping descriptors under their
//! interface; [`classify`] tells CCID from ICCD.
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[macro_use]
mod util;

mod build;
mod ccid;
mod classify;
mod codes;
mod config;
mod device;
mod endpoint;
mod error;
mod iccd;
mod iface;
mod raw;
mod string;

pub use build::{
    AssociationFields, BuildError, CcidFields, ConfigurationBuilder, ConfigurationFields,
    DeviceFields, Encode, EndpointFields, InterfaceFields, MAX_STRING_UNITS, QualifierFields,
    encode_lang_ids, encode_string,
};
pub use ccid::{
    CCID_DESCRIPTOR_LEN, CcidContext, CcidDescriptor, CcidViolation, ExchangeLevel, Features,
    LcdLayout, Mechanical, PinSupport, Profile, Protocols, SynchProtocols, VoltageSupport,
};
pub use classify::{Classification, Confidence, SmartCardKind, classify};
pub use codes::{DescriptorType, class};
pub use config::{
    ClassSpecific, ConfigAttributes, Configuration, ConfigurationHeader, Descriptor, Descriptors,
    Endpoints, GlobalDescriptors, InterfaceView, Interfaces,
};
pub use device::{DeviceDescriptor, DeviceQualifier};
pub use endpoint::{Direction, EndpointDescriptor, IntervalRule, Speed, TransferType};
pub use error::{Error, Issue, Kind, TotalLengthProblem};
pub use iccd::IccdViolation;
pub use iface::{InterfaceAssociation, InterfaceDescriptor};
pub use raw::{RawDescriptor, RawDescriptors};
pub use string::StringDescriptor;
