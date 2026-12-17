//! Errors and soft findings.

use core::fmt;

use crate::{BuildError, DescriptorType};

/// Which descriptor an [`Error::BadLength`] was found in. USB 2.0 §9.5 (`bLength` rules).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Any descriptor, seen only through its two-byte header (raw framing, USB 2.0 §9.5).
    Header,
    /// Device descriptor, USB 2.0 §9.6.1.
    Device,
    /// `Device_Qualifier` descriptor, USB 2.0 §9.6.2.
    DeviceQualifier,
    /// Configuration descriptor, USB 2.0 §9.6.3.
    Configuration,
    /// `Other_Speed_Configuration` descriptor, USB 2.0 §9.6.4.
    OtherSpeedConfiguration,
    /// Interface descriptor, USB 2.0 §9.6.5.
    Interface,
    /// Interface Association descriptor, USB 3.2 §9.6.4.
    InterfaceAssociation,
    /// Endpoint descriptor, USB 2.0 §9.6.6.
    Endpoint,
    /// String descriptor, USB 2.0 §9.6.7.
    String,
    /// Smart Card Device Class descriptor, CCID 1.1 §5.1.
    Ccid,
    /// A descriptor type this crate does not define. USB 2.0 §9.5.
    Unknown(u8),
}

/// Why a configuration's `wTotalLength` was rejected. USB 2.0 §9.6.3 Table 9-10.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TotalLengthProblem {
    /// Smaller than the configuration descriptor's own `bLength` (it counts that descriptor too).
    BelowHeader,
    /// A descriptor starting at `offset` does not end before `wTotalLength` does.
    EndsInsideDescriptor {
        /// Offset of the straddling descriptor from the start of the configuration.
        offset: usize,
    },
    /// Larger than the bytes supplied.
    ExceedsInput {
        /// Bytes actually supplied.
        available: usize,
    },
}

/// A framing or typing failure. USB 2.0 §9.5.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Fewer bytes remain than the header or `bLength` requires.
    Truncated {
        /// Offset of the descriptor.
        offset: usize,
        /// Bytes required.
        needed: usize,
        /// Bytes left.
        available: usize,
    },
    /// `bLength` below 2 (the walker could not advance), below the size the descriptor kind
    /// defines, or, for strings, an odd payload.
    BadLength {
        /// Offset of the descriptor.
        offset: usize,
        /// What was being read.
        kind: Kind,
        /// The `bLength` found.
        b_length: u8,
        /// The smallest acceptable `bLength`.
        min: u8,
    },
    /// `bDescriptorType` is not the one the typed parser was asked for.
    BadType {
        /// Offset of the descriptor.
        offset: usize,
        /// The type byte found.
        found: u8,
        /// The type wanted.
        expected: DescriptorType,
    },
    /// A configuration's `wTotalLength` is unusable.
    BadTotalLength {
        /// The value read.
        w_total_length: u16,
        /// What is wrong with it.
        reason: TotalLengthProblem,
    },
    /// A descriptor could not be written. See [`BuildError`].
    Build(BuildError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated {
                offset,
                needed,
                available,
            } => write!(
                f,
                "descriptor at offset {offset} needs {needed} bytes, {available} left"
            ),
            Self::BadLength {
                offset,
                kind,
                b_length,
                min,
            } => write!(
                f,
                "bad bLength {b_length} for {kind:?} at offset {offset} (minimum {min})"
            ),
            Self::BadType {
                offset,
                found,
                expected,
            } => write!(
                f,
                "descriptor at offset {offset} has type {found:#04x}, expected {:#04x}",
                expected.0
            ),
            Self::BadTotalLength {
                w_total_length,
                reason,
            } => write!(f, "bad wTotalLength {w_total_length}: {reason:?}"),
            Self::Build(e) => write!(f, "cannot build descriptor: {e:?}"),
        }
    }
}

impl core::error::Error for Error {}

/// A soft finding: the descriptor parses, but breaks a rule the specification states.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Issue {
    /// `bMaxPacketSize0` is not 8, 16, 32 or 64. USB 2.0 §9.6.1 Table 9-8.
    MaxPacketSize0 {
        /// The value found.
        value: u8,
    },
    /// A sub-class code is set while the class code is 0. USB 2.0 §9.6.1, §9.6.5.
    SubClassWithoutClass {
        /// The sub-class found.
        sub_class: u8,
    },
    /// The `Device_Qualifier` `bReserved` byte is not zero. USB 2.0 §9.6.2 Table 9-9.
    QualifierReservedNonZero {
        /// The value found.
        value: u8,
    },
    /// `bmAttributes` bit D7 is clear; it "must be set to one". USB 2.0 §9.6.3 Table 9-10.
    ConfigurationBit7Clear,
    /// `bNumEndpoints` disagrees with the endpoint descriptors present. USB 2.0 §9.6.5.
    EndpointCountMismatch {
        /// Value of `bNumEndpoints`.
        declared: u8,
        /// Endpoint descriptors found in the interface's run.
        found: usize,
    },
    /// A `bcdUSB` nibble is above 9, so the field is not binary-coded decimal. The field is
    /// 0xJJMN: two digits, then one, then one. USB 2.0 §9.6.1, §9.6.2 Table 9-9.
    BcdUsbNotBcd {
        /// The value found.
        value: u16,
    },
    /// The `Device_Qualifier` `bcdUSB` is below 0200h; it "must be at least 2.0". USB 2.0
    /// §9.6.2.
    QualifierBcdUsbBelow2_0 {
        /// The value found.
        value: u16,
    },
    /// An Interface Association's `bFunctionClass` is zero, which "is not allowed in this
    /// descriptor". USB 3.2 §9.6.4 Table 9-24.
    AssociationFunctionClassZero {
        /// `bFirstInterface` of the association, to tell several apart.
        first_interface: u8,
    },
    /// An interface number in an association's range has no interface descriptor in the
    /// configuration, so the associated interfaces are not a contiguous set. USB 3.2 §9.6.4.
    AssociationInterfaceMissing {
        /// `bFirstInterface` of the association.
        first_interface: u8,
        /// The number in the range that is absent. Wider than a byte because
        /// `bFirstInterface + bInterfaceCount` can pass 255.
        number: u16,
    },
    /// An interface in an association's range is described before the association; the
    /// association "must be located before" the interfaces it associates. USB 3.2 §9.6.4.
    AssociationFollowsInterface {
        /// `bFirstInterface` of the association.
        first_interface: u8,
        /// The interface number found ahead of the association.
        number: u8,
    },
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::ToString;

    use super::*;

    #[test]
    fn display_names_the_offset_and_the_rule() {
        let e = Error::BadLength {
            offset: 18,
            kind: Kind::Ccid,
            b_length: 53,
            min: 54,
        };
        let s = e.to_string();
        assert!(s.contains("18") && s.contains("53") && s.contains("54"));
        let t = Error::BadType {
            offset: 2,
            found: 4,
            expected: DescriptorType::ENDPOINT,
        };
        assert!(t.to_string().contains("0x05"));
    }
}
