//! Descriptor type codes and class codes.

/// A `bDescriptorType` value. The inner byte is public so unknown types stay representable.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DescriptorType(pub u8);

impl DescriptorType {
    /// DEVICE. USB 2.0 §9.4 Table 9-5.
    pub const DEVICE: Self = Self(1);
    /// CONFIGURATION. USB 2.0 §9.4 Table 9-5.
    pub const CONFIGURATION: Self = Self(2);
    /// STRING. USB 2.0 §9.4 Table 9-5.
    pub const STRING: Self = Self(3);
    /// INTERFACE. USB 2.0 §9.4 Table 9-5.
    pub const INTERFACE: Self = Self(4);
    /// ENDPOINT. USB 2.0 §9.4 Table 9-5.
    pub const ENDPOINT: Self = Self(5);
    /// `DEVICE_QUALIFIER`. USB 2.0 §9.4 Table 9-5.
    pub const DEVICE_QUALIFIER: Self = Self(6);
    /// `OTHER_SPEED_CONFIGURATION`. USB 2.0 §9.4 Table 9-5.
    pub const OTHER_SPEED_CONFIGURATION: Self = Self(7);
    /// `INTERFACE_POWER` (defined in a different specification). USB 2.0 §9.4 Table 9-5.
    pub const INTERFACE_POWER: Self = Self(8);
    /// `INTERFACE_ASSOCIATION`. USB 3.2 §9.4 Table 9-6 (not in USB 2.0).
    pub const INTERFACE_ASSOCIATION: Self = Self(11);
    /// Smart Card Device Class descriptor ("Functional Descriptor type"). CCID 1.1 §5.1
    /// Table 5.1-1. The same value is HID's class descriptor type, so it is only meaningful
    /// inside an interface of class [`class::SMART_CARD`].
    pub const SMART_CARD: Self = Self(0x21);

    /// The type a received `bDescriptorType` byte names. Bit 7 is reserved and the host ignores
    /// it, USB Common Class Specification 1.0 §3.11.
    pub(crate) const fn from_received(byte: u8) -> Self {
        Self(byte & 0x7F)
    }
}

/// Class codes used by this crate.
pub mod class {
    /// Smart Card Device Class. CCID 1.1 §4.3 Table 4.3-1.
    pub const SMART_CARD: u8 = 0x0B;
    /// Vendor-specific class. USB 2.0 §9.6.5 (`bInterfaceClass`).
    pub const VENDOR: u8 = 0xFF;
    /// Miscellaneous device class, used with an Interface Association descriptor.
    /// Interface Association Descriptor ECN, Table 1-1 (class `EFh`, sub-class 02h, protocol 01h).
    pub const MISC: u8 = 0xEF;
}
